#!/usr/bin/env python3
'''Живой E2E BloxAgent на Windows: notepad.exe + bloxagent.dll + named pipe + MCP stdio.

Запуск:
    python agent/e2e_live.py

Что проверяется:
  * SDK (bloxagent.injector + Client): manual map в notepad.exe, ping/state/console/
    exec(executor_not_ready)/diagnose/shutdown, процесс жив после инжекта и после
    shutdown, пайп после shutdown закрыт и объясняет причину;
  * MCP: agent/run_mcp.py отдельным stdio-процессом, initialize / tools/list /
    blox_state / blox_exec / blox_console / blox_diagnose / blox_attach / blox_detach,
    UTF-8 на входе и выходе, чистый stdout (только JSON-RPC), коды ошибок.

Код возврата: 0 — зелёный или нечего тестировать (SKIP), 1 — есть падения.
Этот же модуль используют agent/tests/test_live_inject.py и test_mcp_live.py.
'''

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

AGENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = AGENT_DIR.parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from bloxagent import injector
from bloxagent.client import PIPE_PREFIX, Client
from bloxagent.injector import InjectorError
from bloxagent.protocol import PROTOCOL_VERSION, BloxError

TARGET_EXE = os.environ.get('BLOXAGENT_LIVE_TARGET', 'notepad.exe')
CONNECT_TIMEOUT = 10.0
MCP_TIMEOUT = 120.0
START_DELAY = 1.0


class Skip(Exception):
    '''Живой прогон невозможен: нет сборки, цели или ОС не та.'''


class CheckFailed(AssertionError):
    '''Критичная проверка не прошла: сессия прекращается, ресурсы чистятся.'''


class Checks:
    '''Счётчик проверок и печать транскрипта в стиле unittest.'''

    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdout
        self.passed = 0
        self.failed = 0
        self.rows: List[tuple] = []

    def line(self, text: str) -> None:
        print(text, file=self.stream, flush=True)

    def ok(self, name: str, detail: str = '') -> None:
        self.passed += 1
        self.rows.append((name, True, detail))
        self.line('ok   %-54s %s' % (name, detail))

    def fail(self, name: str, detail: str = '') -> None:
        self.failed += 1
        self.rows.append((name, False, detail))
        self.line('FAIL %-54s %s' % (name, detail))

    def expect(self, name: str, condition: Any, detail: str = '') -> bool:
        if condition:
            self.ok(name, detail)
        else:
            self.fail(name, detail)
        return bool(condition)

    def require(self, name: str, condition: Any, detail: str = '') -> None:
        if not self.expect(name, condition, detail):
            raise CheckFailed(name)

    @property
    def total(self) -> int:
        return self.passed + self.failed


def require_live():
    '''Возвращает (injector.exe, dll, target exe) или бросает Skip с причиной.'''
    if sys.platform != 'win32':
        raise Skip('живой инжект проверяется только на Windows')
    try:
        exe = injector.find_injector()
    except InjectorError as exc:
        raise Skip('blox-inject.exe недоступен: %s' % exc)
    try:
        dll = injector.find_dll()
    except InjectorError as exc:
        raise Skip('bloxagent.dll недоступна: %s' % exc)
    target = shutil.which(TARGET_EXE)
    if not target and Path(TARGET_EXE).is_file():
        target = str(Path(TARGET_EXE).resolve())
    if not target:
        raise Skip('целевой exe не найден: %s' % TARGET_EXE)
    return exe, dll, target


def start_target(target: str) -> subprocess.Popen:
    '''Стартует notepad.exe; если он сразу умер (stub Store-версии) — Skip.'''
    try:
        proc = subprocess.Popen([target])
    except OSError as exc:
        raise Skip('не удалось запустить %s: %s' % (target, exc))
    time.sleep(START_DELAY)
    if proc.poll() is not None:
        raise Skip('%s завершился через %.1f c (rc=%s): похоже на stub, а не процесс'
                   % (target, START_DELAY, proc.returncode))
    return proc


def stop_target(proc: Optional[subprocess.Popen]) -> None:
    '''Kill+wait, без исключений: это уборка, а не проверка.'''
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
        return
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def process_alive(proc: Optional[subprocess.Popen]) -> bool:
    return proc is not None and proc.poll() is None


def inject_with_sdk(pid: int, dll: Path):
    '''Инжект через SDK (injector module), метод manual.'''
    return injector.attach_and_connect(pid=pid, dll=str(dll), method='manual',
                                       connect_timeout=CONNECT_TIMEOUT)


def run_sdk_e2e(checks: Checks) -> None:
    '''Полный живой цикл SDK: инжект -> команды -> shutdown -> уборка.'''
    exe, dll, target = require_live()
    checks.line('--- SDK: %s + manual map + named pipe ---' % Path(target).name)
    proc = start_target(target)
    client: Optional[Client] = None
    try:
        data, client = inject_with_sdk(proc.pid, dll)
        checks.expect('SDK attach: ok', data.get('ok') is True,
                      'rc=%s elapsed_ms=%s' % (data.get('rc'), data.get('elapsed_ms')))
        checks.expect('SDK attach: pid цели', data.get('pid') == proc.pid,
                      'pid=%s' % data.get('pid'))
        checks.expect('SDK attach: method=manual', data.get('method') == 'manual',
                      str(data.get('method')))
        checks.require('SDK attach: base — hex',
                       isinstance(data.get('base'), str) and data['base'].startswith('0x'),
                       str(data.get('base')))
        checks.expect('SDK attach: pipe по PROTOCOL §2',
                      data.get('pipe') == '%s%d' % (PIPE_PREFIX, proc.pid),
                      str(data.get('pipe')))
        checks.require('процесс жив после инжекта', process_alive(proc),
                       'rc=%s' % proc.poll())

        info = client.payload_info
        checks.expect('ping: pong', info.get('pong') is True, '')
        checks.expect('ping: pid', info.get('pid') == proc.pid, str(info.get('pid')))
        checks.expect('ping: version 1.x',
                      str(info.get('version', '')).startswith('1.'),
                      str(info.get('version')))
        checks.expect('ping: arch=x64', info.get('arch') == 'x64', str(info.get('arch')))

        state = client.state()
        modules = state.get('modules') or []
        checks.expect('state: modules не пуст',
                      isinstance(modules, list) and len(modules) > 0,
                      'modules=%d' % len(modules))
        executor = state.get('executor') or {}
        checks.expect('state: executor не готов (в notepad нет Luau)',
                      executor.get('ready') is False, 'reason=%s' % executor.get('reason'))
        checks.expect('state: причина отказа названа', bool(executor.get('reason')),
                      str(executor.get('reason')))

        lines = client.console(20)
        checks.require('console: непустой лог DLL',
                       isinstance(lines, list) and len(lines) > 0,
                       'lines=%d' % len(lines))
        first = lines[0] if lines else {}
        checks.expect('console: формат t/level/text',
                      isinstance(first, dict) and {'t', 'level', 'text'} <= set(first),
                      str(sorted(first)) if isinstance(first, dict) else repr(first))
        checks.expect('console: лог содержит старт агента',
                      any('bloxagent' in str(item.get('text', '')).lower() for item in lines),
                      ' | '.join(str(item.get('text')) for item in lines[:3]))

        try:
            client.exec('print(1)')
        except BloxError as exc:
            checks.expect('exec: executor_not_ready', exc.code == 'executor_not_ready',
                          str(exc))
        else:
            checks.fail('exec: executor_not_ready', 'exec неожиданно прошёл')

        diag = client.diagnose()['executor']
        checks.expect('diagnose: ready=false', diag.get('ready') is False, '')
        checks.expect('diagnose: reason=game_module_not_found',
                      diag.get('reason') == 'game_module_not_found',
                      str(diag.get('reason')))
        checks.expect('diagnose: missing перечислен', bool(diag.get('missing')),
                      ','.join(diag.get('missing') or []))

        checks.expect('shutdown: ok', client.shutdown().get('ok') is True, '')
        checks.expect('shutdown: клиент закрыт', client.connected is False, '')
        client = None
        time.sleep(0.3)
        checks.require('процесс жив после shutdown', process_alive(proc),
                       'rc=%s' % proc.poll())

        probe = Client(pid=proc.pid, connect_timeout=1.0)
        try:
            probe.connect()
        except BloxError as exc:
            checks.expect('после shutdown пайп закрыт', exc.code == 'connect_failed',
                          str(exc))
            checks.expect('connect_failed объясняет причину',
                          'пайп не создан' in str(exc), str(exc)[:180])
        else:
            checks.fail('после shutdown пайп закрыт',
                        'пайп всё ещё принимает подключения')
            probe.close()
    finally:
        if client is not None:
            client.close()
        stop_target(proc)
    checks.expect('cleanup: notepad убит', proc.poll() is not None,
                  'rc=%s' % proc.poll())


class McpSession:
    '''agent/run_mcp.py как отдельный процесс: JSON-RPC построчно поверх stdio.'''

    def __init__(self, args: List[str], timeout: float = MCP_TIMEOUT) -> None:
        self.args = list(args)
        self.timeout = float(timeout)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(AGENT_DIR)
        # Проверяем именно самонастройку сервера на UTF-8, а не унаследованную локаль.
        for key in ('PYTHONIOENCODING', 'PYTHONUTF8', 'PYTHONLEGACYWINDOWSSTDIO'):
            env.pop(key, None)
        self.proc = subprocess.Popen(
            [sys.executable, str(AGENT_DIR / 'run_mcp.py')] + self.args,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(PROJECT_ROOT), env=env, text=True, encoding='utf-8',
            errors='replace', bufsize=1)
        self.lines: List[str] = []
        self.stderr_lines: List[str] = []
        self.unexpected: List[str] = []
        self.requests = 0
        self._next_id = 1
        self._queue: queue.Queue = queue.Queue()
        self._reader = threading.Thread(target=self._read_stdout, name='mcp-stdout',
                                        daemon=True)
        self._writer = threading.Thread(target=self._read_stderr, name='mcp-stderr',
                                        daemon=True)
        self._reader.start()
        self._writer.start()

    def _read_stdout(self) -> None:
        stream = self.proc.stdout
        if stream is None:
            return
        for line in stream:
            self.lines.append(line)
            self._queue.put(line)
        self._queue.put(None)

    def _read_stderr(self) -> None:
        stream = self.proc.stderr
        if stream is None:
            return
        for line in stream:
            self.stderr_lines.append(line.rstrip('\n'))

    def stderr_text(self) -> str:
        return ' | '.join(self.stderr_lines[-10:])

    def _write(self, message: Dict[str, Any]) -> None:
        if self.proc.stdin is None or self.proc.poll() is not None:
            raise CheckFailed('MCP-процесс уже завершился: rc=%s; stderr: %s'
                              % (self.proc.returncode, self.stderr_text()))
        try:
            self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + '\n')
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise CheckFailed('не записать в stdin MCP: %s' % exc) from exc

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        message: Dict[str, Any] = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            message['params'] = params
        self._write(message)

    def request(self, method: str, params: Optional[Dict[str, Any]] = None,
                timeout: Optional[float] = None) -> Dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        message: Dict[str, Any] = {'jsonrpc': '2.0', 'id': msg_id, 'method': method}
        if params is not None:
            message['params'] = params
        self._write(message)
        self.requests += 1
        return self._await(msg_id, self.timeout if timeout is None else float(timeout),
                           method)

    def _await(self, msg_id: int, timeout: float, method: str) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise CheckFailed('MCP не ответил на %s (id=%s) за %.0f c; stderr: %s'
                                  % (method, msg_id, timeout, self.stderr_text()))
            try:
                raw = self._queue.get(timeout=min(remain, 2.0))
            except queue.Empty:
                if self.proc.poll() is not None:
                    raise CheckFailed(
                        'MCP-процесс завершился (rc=%s), не ответив на %s; stderr: %s'
                        % (self.proc.returncode, method, self.stderr_text()))
                continue
            if raw is None:
                raise CheckFailed('stdout MCP закрылся до ответа на %s; stderr: %s'
                                  % (method, self.stderr_text()))
            text = raw.strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                raise CheckFailed('в stdout MCP не-JSON: %r' % text[:300])
            if isinstance(message, dict) and message.get('id') == msg_id:
                return message
            self.unexpected.append(text)

    def call(self, name: str, arguments: Optional[Dict[str, Any]] = None,
             timeout: Optional[float] = None):
        reply = self.request('tools/call',
                             {'name': name, 'arguments': arguments or {}}, timeout)
        error = reply.get('error')
        if isinstance(error, dict):
            raise CheckFailed('tools/call %s вернул JSON-RPC error: %s' % (name, error))
        result = reply.get('result')
        if not isinstance(result, dict):
            raise CheckFailed('tools/call %s без result: %r' % (name, reply))
        content = result.get('content') or []
        text = ''
        if content and isinstance(content[0], dict):
            text = content[0].get('text') or ''
        return bool(result.get('isError')), text

    def wait(self, timeout: float = 15.0) -> int:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                return self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                return self.proc.wait(timeout=5)

    def stdout_report(self):
        '''Возвращает (плохие_строки, число_валидных_jsonrpc_ответов).'''
        bad: List[str] = []
        parsed = 0
        for raw in self.lines:
            text = raw.strip()
            if not text:
                bad.append('<пустая строка>')
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError as exc:
                bad.append('%r (%s)' % (text[:120], exc))
                continue
            if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
                bad.append('не JSON-RPC 2.0: %r' % text[:120])
                continue
            parsed += 1
        return bad, parsed

    def close(self) -> None:
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        finally:
            for thread in (self._reader, self._writer):
                thread.join(timeout=3)
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass


def run_mcp_e2e(checks: Checks) -> None:
    '''MCP-сессия поверх живого notepad.exe: A — к готовому пайпу, B — через attach.'''
    exe, dll, target = require_live()
    checks.line('--- MCP: run_mcp.py stdio + живой %s ---' % Path(target).name)
    proc_a: Optional[subprocess.Popen] = None
    proc_b: Optional[subprocess.Popen] = None
    client_a: Optional[Client] = None
    session: Optional[McpSession] = None
    tmp = tempfile.TemporaryDirectory(prefix='blox-e2e-')
    try:
        scripts = Path(tmp.name)
        proc_a = start_target(target)
        data, client_a = inject_with_sdk(proc_a.pid, dll)
        checks.require('MCP-стенд: notepad A инжектирован', process_alive(proc_a),
                       'pid=%s' % proc_a.pid)
        # Пайп payload'а держит одного клиента: SDK отпускает его до старта MCP,
        # иначе CreateFile получит ERROR_PIPE_BUSY.
        client_a.close()
        client_a = None
        checks.expect('MCP-стенд: SDK отпустил пайп', True, '')

        session = McpSession(['--pid', str(proc_a.pid), '--process', TARGET_EXE,
                              '--scripts', str(scripts)])
        reply = session.request('initialize', {'protocolVersion': '2024-11-05',
                                                'capabilities': {},
                                                'clientInfo': {'name': 'bloxagent-e2e',
                                                               'version': '1.0.0'}})
        result = reply.get('result') or {}
        checks.require('MCP initialize: protocolVersion',
                       result.get('protocolVersion') == '2024-11-05',
                       str(result.get('protocolVersion')))
        checks.expect('MCP initialize: serverInfo.name',
                      (result.get('serverInfo') or {}).get('name') == 'bloxagent',
                      str(result.get('serverInfo')))
        checks.expect('MCP initialize: instructions не пуст',
                      bool(result.get('instructions')), '')

        session.notify('notifications/initialized')
        checks.expect('MCP ping: пустой результат',
                      session.request('ping').get('result') == {}, '')

        listing = session.request('tools/list').get('result') or {}
        names = {tool.get('name') for tool in listing.get('tools') or []}
        checks.require('MCP tools/list: 16 инструментов', len(names) == 16,
                       ','.join(sorted(str(name) for name in names)))
        checks.expect('MCP tools/list: wait/tail/run на месте',
                      {'blox_wait_console', 'blox_tail_console', 'blox_run'} <= names, '')
        checks.expect('MCP tools/list: blox_state — алиас blox_status',
                      'blox_state' in names and 'blox_status' in names, '')
        checks.expect('MCP tools/list: все схемы — object',
                      all(isinstance(tool.get('inputSchema'), dict)
                          and tool['inputSchema'].get('type') == 'object'
                          for tool in listing.get('tools') or []), '')

        is_error, text = session.call('blox_state')
        checks.require('blox_state: ok', is_error is False, text[:150])
        state = json.loads(text)
        checks.expect('blox_state: pid', state.get('pid') == proc_a.pid,
                      str(state.get('pid')))
        checks.expect('blox_state: target — пайп A',
                      'BloxAgent.%d' % proc_a.pid in str(state.get('target')),
                      str(state.get('target')))
        executor = state.get('executor') or {}
        checks.expect('blox_state: executor.ready=false',
                      executor.get('ready') is False, 'reason=%s' % executor.get('reason'))
        is_error, text = session.call('blox_status')
        checks.expect('blox_status: тот же pid, что blox_state',
                      is_error is False and json.loads(text).get('pid') == state.get('pid'),
                      text[:120])

        is_error, text = session.call('blox_exec', {'script': 'print("hi")'})
        checks.require('blox_exec: executor_not_ready',
                       is_error is True and 'executor_not_ready' in text, text[:180])
        checks.expect('blox_exec: без Traceback в тексте', 'Traceback' not in text, '')
        is_error, text = session.call('blox_exec',
                                      {'script': 'print(1)', 'timeout_ms': 0})
        checks.expect('blox_exec: timeout_ms=0 отбит до пайпа',
                      is_error is True and 'timeout_ms' in text, text[:150])

        is_error, text = session.call('blox_console', {'limit': 10})
        checks.require('blox_console: ok', is_error is False, text[:150])
        console = json.loads(text)
        lines = console.get('lines') or []
        checks.expect('blox_console: count = len(lines) > 0',
                      console.get('count') == len(lines) and len(lines) > 0,
                      'count=%s' % console.get('count'))
        checks.expect('blox_console: у строки есть t/level/text',
                      bool(lines) and {'t', 'level', 'text'} <= set(lines[0]),
                      str(sorted(lines[0])) if lines else '')

        is_error, text = session.call('blox_tail_console', {'n': 5})
        checks.require('blox_tail_console: ok', is_error is False, text[:150])
        tail = json.loads(text)
        checks.expect('blox_tail_console: count = len(lines) > 0',
                      tail.get('count') == len(tail.get('lines') or [])
                      and tail.get('count') > 0, 'count=%s' % tail.get('count'))
        is_error, text = session.call('blox_tail_console', {'n': 5})
        checks.expect('blox_tail_console: второй вызов без дублей',
                      is_error is False and json.loads(text).get('count') == 0,
                      text[:150])

        is_error, text = session.call('blox_wait_console',
                                      {'pattern': 'bloxagent', 'timeout_ms': 2000})
        checks.require('blox_wait_console: ok', is_error is False, text[:150])
        waited = json.loads(text)
        checks.expect('blox_wait_console: ok и matched',
                      waited.get('ok') is True
                      and bool((waited.get('matched') or {}).get('text')), text[:150])

        is_error, text = session.call('blox_run', {'script': 'print("hi")',
                                                   'pattern': 'hi',
                                                   'timeout_ms': 2000})
        checks.require('blox_run: вызов вернулся', is_error is False, text[:150])
        ran = json.loads(text)
        checks.expect('blox_run: executor_not_ready без зависания',
                      ran.get('ok') is False and ran.get('reason') == 'exec_error'
                      and ran.get('code') == 'executor_not_ready', text[:200])

        is_error, text = session.call('blox_diagnose')
        checks.require('blox_diagnose: ok', is_error is False, text[:150])
        diag = json.loads(text)
        checks.expect('blox_diagnose: ready=false', diag.get('ready') is False, '')
        checks.expect('blox_diagnose: reason=game_module_not_found',
                      diag.get('reason') == 'game_module_not_found',
                      str(diag.get('reason')))

        cyr = "print('привет')"
        is_error, text = session.call('blox_write_script',
                                      {'path': 'проверка.lua', 'content': cyr})
        checks.require('blox_write_script: UTF-8 путь и текст', is_error is False,
                       text[:180])
        written = scripts / 'проверка.lua'
        checks.expect('blox_write_script: файл на диске в UTF-8',
                      written.is_file() and written.read_text(encoding='utf-8') == cyr,
                      str(written))
        is_error, text = session.call('blox_read_script', {'path': 'проверка.lua'})
        checks.expect('blox_read_script: кириллица вернулась целой',
                      is_error is False and json.loads(text).get('content') == cyr,
                      text[:180])

        is_error, text = session.call('blox_read_script', {'path': '../secret.lua'})
        checks.expect('traversal: отбит',
                      is_error is True and 'error: ' in text, text[:150])
        is_error, text = session.call('blox_nope')
        checks.expect('неизвестный инструмент: unknown_tool',
                      is_error is True and 'unknown_tool' in text, text[:150])

        is_error, text = session.call('blox_detach')
        checks.require('blox_detach (A): ok', is_error is False, text[:180])
        checks.expect('blox_detach (A): pid',
                      json.loads(text).get('pid') == proc_a.pid, text[:120])
        time.sleep(0.4)
        checks.expect('blox_detach (A): notepad жив', process_alive(proc_a),
                      'rc=%s' % proc_a.poll())

        is_error, text = session.call('blox_state')
        checks.expect('после detach: connect_failed',
                      is_error is True and 'connect_failed' in text, text[:180])
        checks.expect('после detach: подсказка про пайп',
                      'пайп не создан' in text, text[:220])

        checks.line('--- MCP: blox_attach в свежий notepad B ---')
        proc_b = start_target(target)
        is_error, text = session.call('blox_attach',
                                      {'pid': proc_b.pid, 'method': 'manual'})
        checks.require('blox_attach (B): ok', is_error is False, text[:220])
        attach = json.loads(text)
        checks.expect('blox_attach (B): pid', attach.get('pid') == proc_b.pid,
                      str(attach.get('pid')))
        checks.expect('blox_attach (B): method=manual',
                      attach.get('method') == 'manual', str(attach.get('method')))
        checks.expect('blox_attach (B): pipe',
                      'BloxAgent.%d' % proc_b.pid in str(attach.get('pipe')),
                      str(attach.get('pipe')))
        checks.expect('blox_attach (B): executor_ready=false',
                      attach.get('executor_ready') is False,
                      'reason=%s' % attach.get('executor_reason'))
        checks.expect('blox_attach (B): notepad жив', process_alive(proc_b), '')

        is_error, text = session.call('blox_status')
        checks.require('blox_status после attach: ok', is_error is False, text[:150])
        checks.expect('blox_status после attach: pid B',
                      json.loads(text).get('pid') == proc_b.pid, text[:120])
        is_error, text = session.call('blox_exec', {'script': 'print("hi")'})
        checks.expect('blox_exec на B: executor_not_ready',
                      is_error is True and 'executor_not_ready' in text, text[:150])
        is_error, text = session.call('blox_console', {'limit': 5})
        checks.expect('blox_console на B: есть лог',
                      is_error is False
                      and (json.loads(text).get('count') or 0) > 0, text[:150])

        is_error, text = session.call('blox_detach')
        checks.expect('blox_detach (B): ok', is_error is False, text[:180])
        time.sleep(0.4)
        checks.expect('blox_detach (B): notepad жив', process_alive(proc_b),
                      'rc=%s' % proc_b.poll())

        reply = session.request('shutdown')
        checks.expect('MCP shutdown: пустой result',
                      reply.get('result') == {}, str(reply)[:150])
        rc = session.wait(timeout=15)
        checks.expect('MCP-процесс завершился rc=0', rc == 0, 'rc=%s' % rc)
        session._reader.join(timeout=5)

        bad, parsed = session.stdout_report()
        checks.expect('stdout: только JSON-RPC, без мусора', not bad,
                      '; '.join(bad[:3]))
        checks.expect('stdout: ответов столько же, сколько запросов',
                      parsed == session.requests,
                      'parsed=%d requests=%d' % (parsed, session.requests))
        checks.expect('stdout: ни одной лишней строки',
                      len([line for line in session.lines if line.strip()]) == parsed,
                      'lines=%d parsed=%d' % (len(session.lines), parsed))
        checks.expect('stdout: чужих id не было', not session.unexpected,
                      '; '.join(session.unexpected[:2]))
        checks.expect('stderr: диагностика отдельно от stdout',
                      any('bloxagent mcp' in line for line in session.stderr_lines),
                      session.stderr_text()[:160])
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        if client_a is not None:
            client_a.close()
        stop_target(proc_b)
        stop_target(proc_a)
        tmp.cleanup()


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='replace')
        except (AttributeError, ValueError):
            pass
    checks = Checks()
    print('=== BloxAgent live E2E: %s ===' % TARGET_EXE, flush=True)
    try:
        exe, dll, target = require_live()
    except Skip as exc:
        print('SKIP: %s' % exc, flush=True)
        return 0
    print('injector: %s' % exe, flush=True)
    print('dll:      %s' % dll, flush=True)
    print('target:   %s' % target, flush=True)
    status = 0
    for name, runner in (('SDK', run_sdk_e2e), ('MCP', run_mcp_e2e)):
        try:
            runner(checks)
        except CheckFailed as exc:
            checks.line('!! сессия %s прервана на проверке: %s' % (name, exc))
            status = 1
        except Skip as exc:
            checks.line('!! сессия %s: SKIP (%s)' % (name, exc))
        except Exception:
            checks.line('!! сессия %s упала:' % name)
            traceback.print_exc()
            status = 1
    print('-' * 74)
    ok = status == 0 and checks.failed == 0
    print('LIVE E2E %s: %d ok, %d fail'
          % ('PASS' if ok else 'FAIL', checks.passed, checks.failed), flush=True)
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
