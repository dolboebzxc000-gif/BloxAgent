#!/usr/bin/env python3
"""Точка входа MCP-сервера без установки пакета: python agent\run_mcp.py [--project ...]."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bloxagent.mcp_server import main

if __name__ == "__main__":
    raise SystemExit(main())
