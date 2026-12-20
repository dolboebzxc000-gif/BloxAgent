'''Живой MCP E2E: notepad.exe + bloxagent.dll + agent/run_mcp.py по stdio.

Проверяет настоящий JSON-RPC-цикл (initialize/tools/list/tools/call/shutdown),
blox_state/blox_exec/blox_console/blox_diagnose/blox_attach/blox_detach,
UTF-8 на входе и выходе и то, что stdout содержит только JSON-RPC.
Без build/bin/bloxagent.dll и notepad.exe тест скипается с причиной.
'''

import sys
import unittest
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

import e2e_live as live


class LiveMcpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            live.require_live()
        except live.Skip as exc:
            raise unittest.SkipTest(str(exc))

    def test_live_mcp_session(self):
        checks = live.Checks()
        try:
            live.run_mcp_e2e(checks)
        except live.CheckFailed as exc:
            self.fail('живая MCP-проверка не прошла: %s' % exc)
        except live.Skip as exc:
            self.skipTest(str(exc))
        self.assertEqual(checks.failed, 0,
                         [row for row in checks.rows if not row[1]])
        self.assertGreater(checks.passed, 0)


if __name__ == '__main__':
    unittest.main()
