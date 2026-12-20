'''Живой E2E: notepad.exe + bloxagent.dll через SDK (skip, если сборки нет).

Тест не мокает ничего: стартует настоящий notepad.exe, делает manual map,
подключается к пайпу и проходит ping/state/console/diagnose/shutdown.
'''

import sys
import unittest
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

import e2e_live as live


class LiveInjectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            live.require_live()
        except live.Skip as exc:
            raise unittest.SkipTest(str(exc))

    def test_live_inject_cycle(self):
        checks = live.Checks()
        try:
            live.run_sdk_e2e(checks)
        except live.CheckFailed as exc:
            self.fail('живая проверка не прошла: %s' % exc)
        except live.Skip as exc:
            self.skipTest(str(exc))
        self.assertEqual(checks.failed, 0,
                         [row for row in checks.rows if not row[1]])
        self.assertGreater(checks.passed, 0)


if __name__ == '__main__':
    unittest.main()
