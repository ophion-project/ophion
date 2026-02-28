"""
python_modules/m_example.py — demonstration Python module for Ophion.

Shows how to:
  - Register an IRC command with multiple handler slots
  - Attach to server hooks
  - Use the ophion API (sendto_one, find_channel, log, me, etc.)
  - Perform setup and teardown in modinit / moddeinit

Load with:   /modload m_example.py
Unload with: /modunload m_example.py

Once loaded, any connected client can try:
  /PYPING                → replies with a PONG
  /PYINFO                → server, runtime and Python module overview
  /PYINFO MODULES        → list loaded Ophion Python modules with commands/hooks
"""

import ophion
from ophion import me, log, find_client, find_channel

# ---------------------------------------------------------------------------
# Module metadata — read by pymod.c and shown in MODLIST output.
# Use plain 'version' and 'description', not the dunder forms.
# ---------------------------------------------------------------------------
version     = "0.1"
description = "Example Python module for Ophion"


# ---------------------------------------------------------------------------
# modinit / moddeinit lifecycle hooks
# ---------------------------------------------------------------------------

def modinit():
    """Called once when the module is loaded."""
    log(f"m_example: loaded on {me.name} (Ophion Python bridge demo)")
    return True   # return False to abort load


def moddeinit():
    """Called once just before the module is unloaded."""
    log("m_example: unloading")


# ---------------------------------------------------------------------------
# IRC command: PYPING
#
# Usage (from a client):  PYPING [optional-text]
#
# handler slots registered: "user" and "oper"
# min_params=0 means no arguments required.
# ---------------------------------------------------------------------------

@ophion.command("PYPING", handlers=["user", "oper"], min_params=0)
def cmd_pyping(client, source, parc, parv):
    """Reply to a PYPING with a PONG-style notice."""
    arg = parv[1] if parc > 1 else "pong"
    client.notice(f"PYPING :{arg}")


# ---------------------------------------------------------------------------
# IRC command: PYINFO
#
# Usage:  PYINFO [MODULES]
#
# With no argument: prints server identity, Python runtime details, OS
# platform, process ID, peak RSS, and a count of loaded Ophion Python modules.
#
# With argument MODULES: lists every loaded Ophion Python module together
# with the IRC commands and hook names it has registered.
# ---------------------------------------------------------------------------

@ophion.command("PYINFO", handlers=["user", "oper"], min_params=0)
def cmd_pyinfo(client, source, parc, parv):
    """Send server / Python runtime info; PYINFO MODULES lists loaded py-mods."""
    import sys
    import os
    import platform
    import resource

    subcommand = parv[1].upper() if parc > 1 else ""

    if subcommand == "MODULES":
        # Collect every sys.modules entry that looks like an Ophion Python module.
        py_mods = sorted(
            (name, mod)
            for name, mod in sys.modules.items()
            if hasattr(mod, "_ophion_commands") or hasattr(mod, "_ophion_hooks")
        )
        if not py_mods:
            client.notice("No Ophion Python modules currently loaded.")
            return
        client.notice(f"--- Ophion Python modules: {len(py_mods)} loaded ---")
        for name, mod in py_mods:
            ver  = getattr(mod, "version",     "?")
            desc = getattr(mod, "description", "(no description)")
            cmds = sorted(getattr(mod, "_ophion_commands", {}).keys())
            hooks = sorted({h for h, _ in getattr(mod, "_ophion_hooks", [])})
            client.notice(f"  {name} v{ver} — {desc}")
            if cmds:
                client.notice(f"    Commands : {', '.join(cmds)}")
            if hooks:
                client.notice(f"    Hooks    : {', '.join(hooks)}")
        return

    # --- default: overview ---
    py_mod_count = sum(
        1 for mod in sys.modules.values()
        if hasattr(mod, "_ophion_commands") or hasattr(mod, "_ophion_hooks")
    )
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    client.notice(f"Server   : {me.name}  (SID {me.id})")
    client.notice(
        f"Python   : {sys.version.split()[0]}"
        f"  [{platform.python_implementation()} {platform.python_version()}]"
    )
    client.notice(
        f"Platform : {platform.system()} {platform.release()}"
        f"  ({platform.machine()})"
    )
    client.notice(f"PID      : {os.getpid()}")
    client.notice(f"Peak RSS : {rss_kb} KB")
    client.notice(
        f"PyMods   : {py_mod_count} loaded"
        + ("  (PYINFO MODULES for details)" if py_mod_count else "")
    )
    client.notice(f"Modpath  : {', '.join(p for p in sys.path if p)}")


# ---------------------------------------------------------------------------
# Hook: channel_join
#
# Called whenever a client joins a channel.
# The data object exposes .client (the joining Client) and .chptr (Channel).
# ---------------------------------------------------------------------------

@ophion.hook("channel_join")
def on_channel_join(data):
    """Log every channel join to the server's log."""
    client  = data.client
    channel = data.chptr
    if client is not None and channel is not None:
        log(f"m_example: {client.name} joined {channel.name}", level="main")


# ---------------------------------------------------------------------------
# Hook: client_exit
#
# Called when a client disconnects.  data.client is the departing Client.
# ---------------------------------------------------------------------------

@ophion.hook("client_exit")
def on_client_exit(data):
    """Log client disconnections."""
    client = data.client
    if client is not None:
        log(f"m_example: {client.name} disconnected", level="main")
