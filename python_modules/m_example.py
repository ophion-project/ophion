"""
python_modules/m_example.py — demonstration Python module for Ophion.

Shows how to:
  - Register an IRC command with multiple handler slots
  - Attach to server hooks
  - Use the ophion API (sendto_one, find_channel, log, me, etc.)
  - Schedule repeating and one-shot timers
  - Mutate client/channel state (set_vhost, set_suser, set_topic, disconnect)
  - Iterate channels and clients (ophion.channels(), ophion.clients(), etc.)
  - Perform setup and teardown in modinit / moddeinit

Load with:   /modload m_example.py
Unload with: /modunload m_example.py

Once loaded, any connected client can try:
  /PYPING                → replies with a PONG
  /PYINFO                → server, runtime and Python module overview
  /PYINFO MODULES        → list loaded Ophion Python modules with commands/hooks/timers
  /PYINFO CHANNELS       → list all channels with member counts and modes
  /PYINFO USERS          → list all users currently on the network
  /PYINFO TIMERS         → list active timer names
  /PYSET VHOST <host>    → change your own displayed hostname (oper only)
  /PYSET TOPIC <#chan> <text>  → set a channel topic (oper only)
"""

import ophion
from ophion import me, log, find_client, find_channel

# ---------------------------------------------------------------------------
# Module metadata — read by pymod.c and shown in MODLIST output.
# Use plain 'version' and 'description', not the dunder forms.
# ---------------------------------------------------------------------------
version     = "0.4"
description = "Example Python module for Ophion"


# ---------------------------------------------------------------------------
# modinit / moddeinit lifecycle hooks
# ---------------------------------------------------------------------------

def modinit():
    """Called once when the module is loaded."""
    log(f"m_example: loaded on {me.name} (Ophion Python bridge demo)")
    # Demonstrate an imperative one-shot timer: greet opers 10 s after load.
    ophion.schedule_once("m_example_startup", _startup_notice, delay=10)
    return True   # return False to abort load


def moddeinit():
    """Called once just before the module is unloaded."""
    log("m_example: unloading")


def _startup_notice():
    """Fired once, 10 seconds after the module loads."""
    ophion.snote("m_example: startup timer fired — Python timers are working")


# ---------------------------------------------------------------------------
# Periodic timer (decorator style): heartbeat every 5 minutes.
#
# This is registered with the ircd event loop when the module is loaded
# and automatically cancelled when the module is unloaded.
# ---------------------------------------------------------------------------

@ophion.timer(interval=300, name="m_example_heartbeat")
def heartbeat():
    """Log a heartbeat message every 5 minutes."""
    log("m_example: heartbeat tick", level="main")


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
# with the IRC commands, hook names, and timers it has registered.
# ---------------------------------------------------------------------------

@ophion.command("PYINFO", handlers=["user", "oper"], min_params=0)
def cmd_pyinfo(client, source, parc, parv):
    """Send server / Python runtime info; PYINFO MODULES lists loaded py-mods."""
    import sys
    import os
    import platform
    import resource

    subcommand = parv[1].upper() if parc > 1 else ""

    if subcommand == "CHANNELS":
        chans = ophion.channels()
        if not chans:
            client.notice("No channels currently exist on this server.")
            return
        client.notice(f"--- Channels: {len(chans)} ---")
        for ch in sorted(chans, key=lambda c: c.member_count, reverse=True):
            client.notice(
                f"  {ch.name}  [{ch.member_count} members]  modes:{ch.modes}"
                + (f"  topic:{ch.topic[:40]}" if ch.topic else "")
            )
        return

    elif subcommand == "USERS":
        all_users = ophion.clients()
        local_users = ophion.local_clients()
        client.notice(f"--- Users: {len(all_users)} total, {len(local_users)} local ---")
        for u in sorted(local_users, key=lambda c: c.name.lower()):
            flags = []
            if u.is_oper:   flags.append("oper")
            if u.is_ssl:    flags.append("ssl")
            if u.is_service: flags.append("svc")
            if u.suser:     flags.append(f"acct:{u.suser}")
            client.notice(
                f"  {u.name}!{u.username}@{u.host}  [{u.server}]"
                + (f"  ({', '.join(flags)})" if flags else "")
            )
        return

    elif subcommand == "TIMERS":
        names = ophion.active_timers()
        if not names:
            client.notice("No active Python timers.")
        else:
            client.notice(f"Active Python timers ({len(names)}): {', '.join(names)}")
        return

    elif subcommand == "MODULES":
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
            ver    = getattr(mod, "version",     "?")
            desc   = getattr(mod, "description", "(no description)")
            cmds   = sorted(getattr(mod, "_ophion_commands", {}).keys())
            hooks  = sorted({h for h, _, _p in getattr(mod, "_ophion_hooks", [])})
            timers = [t[0] for t in getattr(mod, "_ophion_timers", [])]
            client.notice(f"  {name} v{ver} — {desc}")
            if cmds:
                client.notice(f"    Commands : {', '.join(cmds)}")
            if hooks:
                client.notice(f"    Hooks    : {', '.join(hooks)}")
            if timers:
                client.notice(f"    Timers   : {', '.join(timers)}")
        return

    # --- default: overview ---
    py_mod_count = sum(
        1 for mod in sys.modules.values()
        if hasattr(mod, "_ophion_commands") or hasattr(mod, "_ophion_hooks")
    )
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    client.notice(f"Server   : {me.name}  (SID {me.id})")
    client.notice(f"Uptime   : {ophion.uptime_str()}")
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
    local_count = len(ophion.local_clients())
    total_count = len(ophion.clients())
    chan_count   = len(ophion.channels())
    client.notice(
        f"Network  : {total_count} users ({local_count} local), {chan_count} channels"
    )
    client.notice(
        f"PyMods   : {py_mod_count} loaded"
        + ("  (PYINFO MODULES for details)" if py_mod_count else "")
    )
    client.notice("Subcommands: MODULES, CHANNELS, USERS, TIMERS")
    client.notice(f"Modpath  : {', '.join(p for p in sys.path if p)}")


# ---------------------------------------------------------------------------
# IRC command: PYSET — demonstrates mutable client/channel API (oper-only)
#
# Usage:
#   /PYSET VHOST <new-hostname>         — change your own vhost
#   /PYSET TOPIC <#channel> <text>      — set a channel topic
#   /PYSET SUSER <account>              — pretend to log in as account
#   /PYSET KICK <#channel> <nick> [reason]  — kick a user from a channel
# ---------------------------------------------------------------------------

@ophion.command("PYSET", handlers=["oper"], min_params=2)
def cmd_pyset(client, source, parc, parv):
    """Demonstrate mutable client/channel properties (oper only)."""
    sub = parv[1].upper()

    if sub == "VHOST":
        if parc < 3:
            client.notice("Usage: PYSET VHOST <new-hostname>")
            return
        try:
            client.set_vhost(parv[2])
            client.notice(
                f"Your hostname is now: {parv[2]}"
                f"  (real: {client.realhost})"
            )
        except ValueError as e:
            client.notice(f"PYSET VHOST error: {e}")

    elif sub == "TOPIC":
        if parc < 4:
            client.notice("Usage: PYSET TOPIC <#channel> <text>")
            return
        chan = find_channel(parv[2])
        if chan is None:
            client.notice(f"No such channel: {parv[2]}")
            return
        try:
            chan.set_topic(parv[3], setter=client.hostmask)
            client.notice(f"Topic set on {chan.name}")
        except ValueError as e:
            client.notice(f"PYSET TOPIC error: {e}")

    elif sub == "SUSER":
        if parc < 3:
            client.notice("Usage: PYSET SUSER <account>  (empty string to log out)")
            return
        try:
            client.set_suser(parv[2])
            if parv[2]:
                client.notice(f"Logged in as account: {parv[2]}")
            else:
                client.notice("Logged out (suser cleared)")
        except ValueError as e:
            client.notice(f"PYSET SUSER error: {e}")

    elif sub == "KICK":
        if parc < 4:
            client.notice("Usage: PYSET KICK <#channel> <nick> [reason]")
            return
        chan = find_channel(parv[2])
        if chan is None:
            client.notice(f"No such channel: {parv[2]}")
            return
        reason = parv[4] if parc > 4 else "Requested by oper"
        if chan.kick(parv[3], reason, kicker=client):
            client.notice(f"Kicked {parv[3]} from {chan.name}")
        else:
            client.notice(f"{parv[3]} is not in {chan.name}")

    else:
        client.notice("PYSET subcommands: VHOST, TOPIC, SUSER, KICK")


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
    """Log client disconnections.

    The client_exit hook exposes the departing client as data.target
    (or equivalently data.client — the API provides both spellings).
    """
    client = data.target   # data.client also works (alias provided by HookData)
    if client is not None:
        comment = data.comment or ""
        log(f"m_example: {client.name} disconnected ({comment})", level="main")
