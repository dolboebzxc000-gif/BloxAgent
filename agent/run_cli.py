#!/usr/bin/env python3
"""Точка входа CLI без установки пакета: python agent\run_cli.py status --pid 1234."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bloxagent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
