#!/usr/bin/env python3
"""
Ophion IRC Server — Setup & Configuration Manager
==================================================
The definitive tool for installing, configuring, and managing your Ophion
server.  All work is delegated to tools/setup.py which contains the full
wizard, menus, build system, and configuration engine.

Quick start
-----------
  python3 setup.py                        first-time setup wizard (simple mode)
  python3 setup.py --mode intermediate    guided setup with more options
  python3 setup.py --mode advanced        full setup with every option
  python3 setup.py --manage               manage an existing ircd.conf
  python3 setup.py --rebuild              incremental recompile after git pull
  python3 setup.py --nuke                 clean rebuild from scratch
  python3 setup.py --build                build & install wizard only
  python3 setup.py --test                 run the test suite
  python3 setup.py --checkconf            check and auto-repair ircd.conf
  python3 setup.py --check-deps           report missing build dependencies
  python3 setup.py --version              print version and exit

Configuration flags
-------------------
  --config PATH      path to ircd.conf (auto-detected if omitted)
  --mode MODE        wizard depth: simple | intermediate | advanced
  --build-type TYPE  meson build type: release (default) | debugoptimized | debug

Full documentation
------------------
  Run with --help, or read tools/setup.py directly.
"""
import sys
import os

# Require Python 3.8+ for f-strings, walrus operator stubs, and typing features
# used throughout tools/setup.py.
if sys.version_info < (3, 8):
    print(
        f"Error: Python 3.8 or later is required "
        f"(you have {sys.version.split()[0]}).",
        file=sys.stderr,
    )
    sys.exit(1)

_here  = os.path.dirname(os.path.abspath(__file__))
_tools = os.path.join(_here, "tools", "setup.py")

if not os.path.exists(_tools):
    print(
        f"Error: tools/setup.py not found at {_tools}\n"
        "Make sure you are running this script from the Ophion source tree root.",
        file=sys.stderr,
    )
    sys.exit(1)

if not os.access(_tools, os.R_OK):
    print(f"Error: cannot read {_tools} — check file permissions.", file=sys.stderr)
    sys.exit(1)

# Execute tools/setup.py in the same process, inheriting all argv.
# Setting __file__ to the tools path ensures source-root detection and
# relative path resolution inside tools/setup.py work correctly.
with open(_tools) as _f:
    _code = compile(_f.read(), _tools, "exec")

exec(_code, {"__name__": "__main__", "__file__": _tools})
