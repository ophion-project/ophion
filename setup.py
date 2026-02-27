#!/usr/bin/env python3
"""
Ophion IRC Server — Setup & Configuration Manager
==================================================
This is the main entry point for setting up and managing your Ophion server.

Quick start:
  python3 setup.py                    — first-time setup wizard (simple mode)
  python3 setup.py --mode intermediate — guided setup with more options
  python3 setup.py --mode advanced     — full setup with every option
  python3 setup.py --manage            — manage an existing ircd.conf
  python3 setup.py --rebuild           — incremental recompile after git pull
  python3 setup.py --nuke              — clean rebuild from scratch

For full documentation see tools/setup.py or run with --help.
"""
import sys
import os

# Delegate to the full setup script in tools/
_here = os.path.dirname(os.path.abspath(__file__))
_tools = os.path.join(_here, "tools", "setup.py")

if not os.path.exists(_tools):
    print(f"Error: tools/setup.py not found at {_tools}", file=sys.stderr)
    sys.exit(1)

# Execute tools/setup.py in the same process, inheriting all argv
with open(_tools) as _f:
    exec(compile(_f.read(), _tools, "exec"), {"__name__": "__main__",
                                               "__file__": _tools})
