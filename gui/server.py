"""Локальный дашборд BloxAgent: HTTP API + статика. stdlib, без зависимостей."""

import argparse
import ctypes
import json
import mimetypes
import os
import re
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

import blox

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
PORT = 45101
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "1.0.0"


class MockClient:
    """Фейковый payload для разработки UI, скриншотов и тестов без DLL."""

    def __init__(self, pid=4242):
        self.pid = int(pid)
        self._lock = threading.Lock()
        now = int(time.time() * 1000)
        self._lines = [
            {"t": now - 4000, "level": "print", "text": "BloxAgent mock: UI online"},
            {"t": now - 2500, "level": "warn", "text": "executor: patterns_not_found (offsets.json не подложен)"},
            {"t": now - 1000, "level": "info", "text": "mock: готов к exec"},
        ]
        self._n = 0

    def ping(self):
        return {"ok": True, "pong": True, "pid": self.pid, "version": SERVER_VERSION,
                "arch": "x64", "uptime_ms": 12345}

    def state(self):
        return {
            "ok": True, "pid": self.pid, "version": SERVER_VERSION, "uptime_ms": 12345,
            "modules": [{"name": "RobloxPlayerBeta.dll", "base": "0x7ff6a1b20000", "size": 17730544}],
            "game": {"name": "RobloxPlayerBeta.dll", "base": "0x7ff6a1b20000", "size": 17730544},
            "module_found": True,
            "executor": {
                "ready": False, "reason": "patterns_not_found",
                "missing": ["luau_load", "lua_newthread", "lua_pcall"],
                "resolved": {},
                "offsets_file": "build\\bin\\bloxagent.offsets.json",
                "diagnose": [
                    {"name": "luau_load", "pattern": "48 89 5C 24 ?? ...", "hits": 0, "addr": None},
                    {"name": "lua_newthread", "pattern": "48 89 5C 24 ?? ...", "hits": 0, "addr": None},
                    {"name": "lua_pcall", "pattern": "48 89 5C 24 ?? ...", "hits": 0, "addr": None},
                ],
            },
        }

    def exec(self, script, timeout_ms=15000):
        with self._lock:
            self._n += 1
            for line in _mock_prints(str(script)):
                self._lines.append({"t": int(time.time() * 1000), "level": "print", "text": line})
        raise blox.BloxError("executor_not_ready", "patterns_not_found", "exec")

    def console(self, limit=200):
        with self._lock:
            return {"ok": True, "lines": [dict(x) for x in self._lines[-int(limit):]]}

    def clear(self):
        with self._lock:
            self._lines = []
        return {"ok": True}

    def diagnose(self):
        return {"ok": True, "executor": self.state()["executor"]}

    def shutdown(self):
        return {"ok": True}

    def close(self):
        pass


def _mock_prints(script):
    out = []
    for chunk in re.split(r"print\s*\(", script)[1:]:
        quote = chunk[:1]
        if quote not in ("'", '"'):
            continue
        end = chunk.find(quote, 1)
        if end > 0:
            out.append(chunk[1:end])
    return out[:64]


class App:
    """Состояние дашборда: одно активное подключение и операции над ним."""

    def __init__(self, mock=False, verbose=False):
        self.mock = bool(mock)
        self.verbose = bool(verbose)
        self.lock = threading.RLock()
        # Инжект долгий; второй параллельный attach должен ждать, а не инжектить ещё раз.
        self.attach_lock = threading.Lock()
        self.client = None
        self.pid = None
        self.method = None
        self.method_note = None
        self.started = time.time()
        self.log = []
        self.last_error = None

    # --- журнал ---------------------------------------------------------
    def _log(self, level, text):
        with self.lock:
            self.log.append({"t": int(time.time() * 1000), "level": level, "text": str(text)})
            self.log = self.log[-500:]

    def recent_log(self):
        with self.lock:
            return list(self.log[-100:])

    # --- процессы -------------------------------------------------------
    def processes(self):
        if self.mock:
            return [{"pid": 4242, "name": "RobloxPlayerBeta.exe"},
                    {"pid": 5150, "name": "RobloxStudioBeta.exe"}]
        procs = blox.roblox_processes()
        with self.lock:
            attached_pid = self.pid
        if attached_pid and not any(p["pid"] == attached_pid for p in procs):
            procs.append({"pid": attached_pid,
                          "name": blox.process_name(attached_pid) or "attached"})
        for proc in procs:
            proc["attached"] = proc["pid"] == attached_pid
        return procs

    # --- состояние ------------------------------------------------------
    def status(self):
        with self.lock:
            client, pid, method = self.client, self.pid, self.method
            method_note = self.method_note
        info = {
            "ok": True,
            "attached": client is not None,
            "pid": pid,
            "method": method,
            "method_note": method_note,
            "injector": os.path.exists(blox.INJECTOR),
            "dll": os.path.exists(blox.DLL),
            "injector_path": blox.INJECTOR,
            "dll_path": blox.DLL,
            "scripts_dir": blox.SCRIPTS,
            "processes": self.processes(),
            "scripts": blox.list_scripts(),
            "mock": self.mock,
            "server_version": SERVER_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "server_uptime_ms": int((time.time() - self.started) * 1000),
            "last_error": self.last_error,
        }
        if client is not None:
            try:
                st = client.state()
                info["executor"] = st.get("executor")
                info["game"] = st.get("game")
                info["agent"] = {"version": st.get("version"),
                                 "uptime_ms": st.get("uptime_ms"),
                                 "pid": st.get("pid"),
                                 "modules": len(st.get("modules") or [])}
                info["agent_error"] = None
            except blox.BloxError as exc:
                self._drop_client("state_failed", exc, expected=client)
                info["attached"] = False
                info["pid"] = None
                info["method"] = None
                info["executor"] = {"ready": False, "reason": "agent_lost", "missing": []}
                info["agent_error"] = str(exc)
                info["last_error"] = str(exc)
        return info

    # --- подключение ----------------------------------------------------
    def require(self):
        with self.lock:
            if self.client is None:
                raise blox.BloxError("not_found", "нет подключения: сначала Inject")
            return self.client

    def _drop_client(self, reason, exc=None, expected=None):
        """Сбросить клиент. expected защищает новый attach от позднего poll'а."""
        with self.lock:
            if expected is not None and self.client is not expected:
                client, pid = expected, None
                message = "устаревший клиент: %s: %s" % (reason, exc) if exc else reason
            else:
                client, self.client = self.client, None
                pid = self.pid
                self.pid = None
                self.method = None
                self.method_note = None
                message = "%s: %s" % (reason, exc) if exc else reason
                self.last_error = message
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001 — сброс не должен падать
                pass
        self._log("error", message)
        if pid is not None:
            self._log("print", "отключено от pid %s" % pid)

    def _transport_error(self, exc, client=None):
        """Транспортная ошибка значит, что соединения больше нет."""
        if getattr(exc, "transport", False):
            self._drop_client("agent_lost", exc, expected=client)
        else:
            with self.lock:
                self.last_error = str(exc)

    def call(self, func):
        """Вызов payload'а с автоматическим сбросом мёртвого канала."""
        client = self.require()
        try:
            return func(client)
        except blox.BloxError as exc:
            self._transport_error(exc, client)
            raise

    def attach(self, pid=None, method="map-inline"):
        with self.attach_lock:
            return self._attach(pid, method)

    def _attach(self, pid=None, method="map-inline"):
        with self.lock:
            if self.client is not None:
                raise blox.BloxError("busy", "уже подключено к pid %s — сначала Detach" % self.pid,
                                     stage="attach")
        if method not in blox.METHODS:
            raise blox.BloxError("bad_request", "неизвестный метод инжекта: %s" % method,
                                 stage="attach")
        if pid is not None:
            if isinstance(pid, (bool, float)):
                raise blox.BloxError("bad_request", "pid должен быть целым", stage="attach")
            try:
                pid = int(pid)
            except (TypeError, ValueError):
                raise blox.BloxError("bad_request", "pid должен быть целым", stage="attach")
            if pid <= 0:
                raise blox.BloxError("bad_request", "pid должен быть положительным", stage="attach")
        if self.mock:
            target = pid or 4242
            with self.lock:
                self.client = MockClient(target)
                self.pid = target
                self.method = method
                self.method_note = None
                self.last_error = None
            self._log("print", "mock attach %s (%s)" % (target, method))
            return {"ok": True, "pid": target, "method": method, "mock": True}
        if pid is None:
            procs = blox.roblox_processes()
            if not procs:
                raise blox.BloxError("not_found", "RobloxPlayerBeta.exe не запущен",
                                     stage="attach")
            pid = procs[0]["pid"]
        if not blox.pid_alive(pid):
            raise blox.BloxError("not_found", "процесса %s нет" % pid, stage="attach")
        try:
            client, info = blox.attach(pid, method)
        except blox.BloxError as exc:
            self.last_error = str(exc)
            self._log("error", str(exc))
            raise
        with self.lock:
            self.client = client
            self.pid = int(pid)
            self.method = str(info.get("method") or method)
            self.method_note = info.get("note") or None
            self.last_error = None
        self._log("print", "injected into pid %s (%s)" % (pid, self.method))
        return info

    def detach(self):
        # Ждём attach, иначе detach во время инжекта оставит подключение живым.
        with self.attach_lock:
            return self._detach()

    def _detach(self):
        with self.lock:
            client, pid, method = self.client, self.pid, self.method
            self.client = None
            self.pid = None
            self.method = None
            self.method_note = None
        warning = None
        if client is not None:
            try:
                client.shutdown()
            except Exception as exc:  # noqa: BLE001 — detach идемпотентен
                warning = str(exc)
            finally:
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass
        elif pid is not None and not self.mock:
            try:
                blox.detach(pid)
            except Exception as exc:  # noqa: BLE001
                warning = str(exc)
        self._log("print", "detached pid %s" % pid if pid else "detached (нет подключения)")
        result = {"ok": True, "pid": pid, "method": method}
        if warning:
            result["warning"] = warning
        return result

    def open_scripts(self):
        os.makedirs(blox.SCRIPTS, exist_ok=True)
        if not self.mock:
            os.startfile(blox.SCRIPTS)
        return {"ok": True, "path": blox.SCRIPTS, "opened": not self.mock}

    def close(self):
        # Ждём инжект: иначе он завершится уже после закрытия сервера и оставит клиента.
        with self.attach_lock:
            with self.lock:
                client = self.client
                self.client = None
                self.pid = None
                self.method = None
                self.method_note = None
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass


APP = None

_SCRIPT_PREFIX = "/api/scripts/"
_GET_ROUTES = ("/api/state", "/api/processes", "/api/console", "/api/diagnose",
               "/api/ping", "/api/scripts", "/api/version")
_POST_ROUTES = ("/api/attach", "/api/detach", "/api/exec", "/api/clear",
                "/api/open-scripts", "/api/scripts")
_DELETE_ROUTES = ("/api/scripts",)


def _known_path(path):
    if path in _GET_ROUTES or path in _POST_ROUTES or path in _DELETE_ROUTES:
        return True
    return path.startswith(_SCRIPT_PREFIX)


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    # SO_REUSEADDR на Windows позволяет занять уже слушающий порт — выключаем.
    allow_reuse_address = False


class Handler(BaseHTTPRequestHandler):
    server_version = "BloxAgent/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if APP is not None and APP.verbose:
            sys.stderr.write("[http] " + (fmt % args) + "\n")

    # --- ответы ---------------------------------------------------------
    def _json(self, obj, status=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Клиент закрыл вкладку — это норма, сервер живёт дальше.
            pass

    def _method_not_allowed(self, method):
        self._json({"ok": False, "error": "method_not_allowed: %s %s" % (method, self.path)},
                   405, {"Allow": "GET, POST, DELETE"})

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise blox.BloxError("bad_request", "неверный Content-Length")
        if length <= 0:
            return {}
        if length > blox.MAX_FRAME:
            raise blox.BloxError("bad_request", "тело больше 16 МиБ")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise blox.BloxError("bad_request", "тело не JSON")
        if not isinstance(data, dict):
            raise blox.BloxError("bad_request", "тело должно быть JSON-объектом")
        return data

    def _static(self, path):
        rel = unquote(path).lstrip("/") or "index.html"
        if "\x00" in rel:
            self.send_error(404)
            return
        full = os.path.abspath(os.path.join(STATIC, rel))
        static_root = os.path.abspath(STATIC)
        try:
            inside = os.path.commonpath([full, static_root]) == static_root
        except ValueError:
            inside = False
        if not inside or not os.path.isfile(full):
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as fh:
            data = fh.read()
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype + (
                "; charset=utf-8" if ctype.startswith("text/") or "javascript" in ctype
                or "json" in ctype else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; "
                             "style-src 'self' 'unsafe-inline'; script-src 'self'")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # --- разбор путей ---------------------------------------------------
    def _script_name(self, path):
        rest = path[len(_SCRIPT_PREFIX):]
        if rest.endswith("/rename"):
            return unquote(rest[:-len("/rename")]), True
        return unquote(rest), False

    def _handle_error(self, exc):
        if isinstance(exc, blox.BloxError):
            self._json(exc.as_dict(), 400)
            return
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        traceback.print_exc()
        self._json({"ok": False, "error": "internal: %s" % exc}, 500)

    # --- GET ------------------------------------------------------------
    def do_GET(self):
        url = urlparse(self.path)
        try:
            if url.path == "/api/state":
                self._json(APP.status())
            elif url.path == "/api/processes":
                self._json({"ok": True, "processes": APP.processes()})
            elif url.path == "/api/version":
                self._json({"ok": True, "name": "bloxagent-dashboard",
                            "version": SERVER_VERSION, "protocol": PROTOCOL_VERSION})
            elif url.path == "/api/console":
                raw = (parse_qs(url.query).get("limit") or ["200"])[0]
                try:
                    limit = int(raw)
                except ValueError:
                    raise blox.BloxError("bad_request", "limit должен быть целым")
                if not 1 <= limit <= 512:
                    raise blox.BloxError("bad_request", "limit вне диапазона 1..512")
                self._json(APP.call(lambda c: c.console(limit=limit)))
            elif url.path == "/api/diagnose":
                self._json(APP.call(lambda c: c.diagnose()))
            elif url.path == "/api/ping":
                self._json(APP.call(lambda c: c.ping()))
            elif url.path == "/api/scripts":
                self._json({"ok": True, "scripts": blox.list_scripts()})
            elif url.path.startswith(_SCRIPT_PREFIX):
                name, rename = self._script_name(url.path)
                if rename:
                    self._method_not_allowed("GET")
                    return
                self._json({"ok": True, "name": name, "source": blox.read_script(name)})
            elif _known_path(url.path):
                self._method_not_allowed("GET")
            elif url.path.startswith("/api/"):
                self._json({"ok": False, "error": "not_found: " + url.path}, 404)
            else:
                self._static(url.path)
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)

    # --- POST -----------------------------------------------------------
    def do_POST(self):
        url = urlparse(self.path)
        try:
            body = self._body()
            if url.path == "/api/attach":
                self._json(APP.attach(pid=body.get("pid"), method=body.get("method") or "map-inline"))
            elif url.path == "/api/detach":
                self._json(APP.detach())
            elif url.path == "/api/exec":
                script = body.get("script")
                if not isinstance(script, str):
                    raise blox.BloxError("bad_request", "поле script должно быть строкой")
                if not script.strip():
                    raise blox.BloxError("bad_request", "пустой скрипт")
                if len(script.encode("utf-8")) > blox.MAX_SCRIPT:
                    raise blox.BloxError("bad_request", "скрипт больше 4 МиБ")
                timeout = body.get("timeout_ms", 15000)
                if isinstance(timeout, bool) or not isinstance(timeout, int) \
                        or not 1 <= timeout <= 120000:
                    raise blox.BloxError("bad_request", "timeout_ms вне диапазона 1..120000")
                self._json(APP.call(lambda c: c.exec(script, timeout_ms=timeout)))
            elif url.path == "/api/clear":
                self._json(APP.call(lambda c: c.clear()))
            elif url.path == "/api/open-scripts":
                self._json(APP.open_scripts())
            elif url.path == "/api/scripts":
                name = body.get("name")
                source = body.get("source")
                if not isinstance(name, str):
                    raise blox.BloxError("bad_request", "поле name обязательно")
                if source is not None and not isinstance(source, str):
                    raise blox.BloxError("bad_request", "поле source должно быть строкой")
                path = blox.write_script(name, source or "")
                self._json({"ok": True, "name": blox._safe_name(name), "path": path})
            elif url.path.startswith(_SCRIPT_PREFIX):
                name, rename = self._script_name(url.path)
                if rename:
                    target = body.get("to") or body.get("name")
                    if not isinstance(target, str) or not target.strip():
                        raise blox.BloxError("bad_request", "поле to обязательно")
                    path = blox.rename_script(name, target)
                    self._json({"ok": True, "name": blox._safe_name(target), "path": path})
                else:
                    source = body.get("source")
                    if not isinstance(source, str):
                        raise blox.BloxError("bad_request", "поле source должно быть строкой")
                    path = blox.write_script(name, source)
                    self._json({"ok": True, "name": blox._safe_name(name), "path": path})
            elif _known_path(url.path):
                self._method_not_allowed("POST")
            else:
                self._json({"ok": False, "error": "not_found: " + url.path}, 404)
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)

    # --- DELETE ---------------------------------------------------------
    def do_DELETE(self):
        url = urlparse(self.path)
        try:
            if url.path.startswith(_SCRIPT_PREFIX):
                name, rename = self._script_name(url.path)
                if rename:
                    self._method_not_allowed("DELETE")
                    return
                blox.delete_script(name)
                self._json({"ok": True, "name": name})
            elif _known_path(url.path):
                self._method_not_allowed("DELETE")
            else:
                self._json({"ok": False, "error": "not_found: " + url.path}, 404)
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)

    # --- прочие методы --------------------------------------------------
    def _other(self):
        url = urlparse(self.path)
        if _known_path(url.path) or url.path.startswith("/api/"):
            self._method_not_allowed(self.command)
        else:
            self._static(url.path)

    def do_PUT(self):
        self._other()

    def do_PATCH(self):
        self._other()

    def do_HEAD(self):
        url = urlparse(self.path)
        if _known_path(url.path):
            self._method_not_allowed("HEAD")
        else:
            self.send_error(404)


def main(argv=None):
    global APP
    ap = argparse.ArgumentParser(description="BloxAgent dashboard")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--mock", action="store_true", help="фейковый payload для UI")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--verbose", action="store_true", help="логировать HTTP-запросы")
    args = ap.parse_args(argv)
    if not 0 <= args.port <= 65535:
        print("порт вне диапазона 0..65535", file=sys.stderr)
        return 2
    APP = App(mock=args.mock, verbose=args.verbose)
    if os.name == "nt":
        # В новой process group Windows по умолчанию глушит Ctrl+C.
        try:
            ctypes.WinDLL("kernel32").SetConsoleCtrlHandler(None, False)
        except Exception:  # noqa: BLE001 — не критично для работы сервера
            pass
    try:
        httpd = DashboardServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        print("не удалось занять 127.0.0.1:%d: %s" % (args.port, exc), file=sys.stderr)
        APP.close()
        return 2
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    url = "http://127.0.0.1:%d/" % port
    print("BloxAgent dashboard: %s%s" % (url, " (mock)" if args.mock else ""), flush=True)
    print("Ctrl+C — остановить", flush=True)
    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nостановлен", flush=True)
    finally:
        httpd.server_close()
        APP.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
