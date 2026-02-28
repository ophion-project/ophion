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
  /PYINFO                → sends build/server info
"""

import ophion
from ophion import me, log, find_client, find_channel

# ---------------------------------------------------------------------------
# Module metadata (optional — shown in /modlist output)
# ---------------------------------------------------------------------------
__version__     = "0.1"
__description__ = "Example Python module for Ophion"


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
def cmd_pyping(client, parc, parv):
    """Reply to a PYPING with a PONG-style notice."""
    arg = parv[1] if parc > 1 else "pong"
    client.notice(f"PYPING :{arg}")


# ---------------------------------------------------------------------------
# IRC command: PYINFO
#
# Usage:  PYINFO
#
# Sends a few lines of server/build information back to the requesting client.
# ---------------------------------------------------------------------------

@ophion.command("PYINFO", handlers=["user", "oper"], min_params=0)
def cmd_pyinfo(client, parc, parv):
    """Send server name and Python module path info to the client."""
    import sys
    client.notice(f"Server  : {me.name}  (SID {me.id})")
    client.notice(f"Python  : {sys.version.split()[0]}")
    client.notice(f"Modpath : {', '.join(sys.path)}")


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
        log(f"m_example: {client.name} joined {channel.name}", level="debug")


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
        log(f"m_example: {client.name} disconnected", level="debug")
