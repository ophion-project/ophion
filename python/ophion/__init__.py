"""
ophion — Python API for the Ophion IRC server module system.

Python modules are .py files placed in the server's python_modules/
directory.  When the ircd loads them it imports this package so that
they can use the decorator API and the helper objects below.

Minimal module skeleton
-----------------------
    import ophion

    description = "My module"
    version     = "1.0"

    def modinit():
        ophion.log(f"Hello from {__name__}!")
        return True          # return False to abort loading

    def moddeinit():
        pass

    @ophion.command("HELLO", handlers=["user", "oper"], min_params=1)
    def m_hello(client, source, parc, parv):
        \"""Handle HELLO from a user.\"""
        source.send(f":{ophion.me.name} NOTICE {source.name} :Hello!")

    @ophion.hook("new_local_user")
    def on_new_user(data):
        client = data.client
        ophion.log(f"New user connected: {client.name}")

    @ophion.timer(interval=60, name="my_heartbeat")
    def heartbeat():
        ophion.log("tick")

Handler slot names
------------------
"unregistered"  — not yet registered (NICK/USER not complete)
"user"          — normal local IRC client
"rclient"       — legacy remote-client type (rarely needed)
"server"        — server-to-server command
"encap"         — ENCAP-encapsulated server command
"oper"          — IRC operator

Hook data
---------
The `data` argument passed to hook handlers is a HookData object.
Its available attributes depend on which hook fired; the most common
ones are listed here.

Common attributes across most hooks:
  data.client    — Client that triggered the hook (may be None)
  data.target    — Secondary Client (for e.g. doing_whois)
  data.chptr     — Channel involved (may be None)
  data.text      — Message text (privmsg/notice hooks)
  data.source_p  — Source client (privmsg hooks)
  data.target_p  — Target client (privmsg_user hook)
  data.account_name  — Account name (account_login hook)
  data.approved  — Approval flag (int); set to 0 to block

client_exit / after_client_exit hook fields:
  data.target    — the client that disconnected (data.client also works)
  data.local_link — local link struct client (may be same as target)
  data.comment   — quit message

umode_changed hook fields:
  data.client    — the client whose modes changed
  data.oldumodes — previous umodes bitmask (int)
  data.oldsnomask — previous snomask bitmask (int)

channel_ban / can_kick / channel_modes_set hook fields:
  data.client   — the client performing the action
  data.chptr    — the channel (also accessible as data.channel)
  data.target   — the target client (for can_kick)
  data.approved — approval flag; set to 0 to block
  data.dir      — mode direction (+1 or -1)
  data.modestr  — mode string being applied
  data.error    — error string (if any)

client_quit hook fields:
  data.client    — the client that quit
  data.reason    — displayed quit reason
  data.orig_reason — original reason before processing

Sending messages
----------------
Use source.send(text) or ophion.sendto_one(client, text).
text must be a complete IRC protocol line (no trailing CRLF needed).

Channel and client iteration
----------------------------
    ophion.channels()          — list of Channel proxies for all channels
    ophion.clients()           — list of Client proxies for all persons
    ophion.local_clients()     — list of Client proxies for locally connected persons
    ophion.find_channel(name)  — Channel proxy or None
    ophion.find_client(nick)   — Client proxy or None (also searches by UID)

Timer / scheduler API
---------------------
Register a repeating timer with the @timer decorator:

    @ophion.timer(interval=300, name="stats_report")
    def report_stats():
        ophion.log(f"Channels: {len(ophion.channels())}")

Or imperatively (e.g. from modinit):

    ophion.schedule("nick_check", enforce_nicks, interval=30)
    ophion.schedule_once("startup_msg", greet_opers, delay=5)
    ophion.cancel_timer("nick_check")
    ophion.active_timers()     — list of currently active timer names

Timers registered by a module are automatically cancelled when the
module is unloaded.  interval/delay must be between 1 and 86400 seconds.

Mutable Client properties
--------------------------
    client.set_suser("AccountName")   # log into a services account
    client.set_suser("")              # log out (clear suser)
    client.set_vhost("users.example.net")  # change displayed hostname
    client.disconnect("Goodbye")      # disconnect; do not use client after

Mutable Channel properties
---------------------------
    channel.set_topic("New topic", setter="NickServ!services@services")
    channel.kick(target_client, "reason")       # kick a user
    channel.invite(target_client)               # send an invite

Blocking actions in hooks
--------------------------
    @ophion.hook("privmsg_channel")
    def filter_msg(data):
        if "badword" in (data.text or "").lower():
            data.approved = 0   # sets the C struct field; blocks the message

Membership flags (returned by client.membership_in(channel))
-------------------------------------------------------------
    ophion.CHFL_VOICE    — +v voiced
    ophion.CHFL_CHANOP   — +o channel operator
    ophion.CHFL_OWNER    — +q channel owner

Server utilities
----------------
    ophion.uptime()              — seconds the server has been running (int)
    ophion.broadcast(text)       — send raw IRC line to all local clients
"""

import functools
import inspect
import sys

try:
    import _ophion_ircd as _ircd
except ImportError as _e:            # running outside the ircd (e.g. tests)
    _ircd = None
    _ircd_import_error = _e
else:
    _ircd_import_error = None

# ---------------------------------------------------------------------------
# Expose membership flag constants at package level for user convenience.
# ---------------------------------------------------------------------------

CHFL_VOICE  = getattr(_ircd, "CHFL_VOICE",  0x0001)
CHFL_CHANOP = getattr(_ircd, "CHFL_CHANOP", 0x0002)
CHFL_OWNER  = getattr(_ircd, "CHFL_OWNER",  0x0004)

# ---------------------------------------------------------------------------
# Module-level decorator registries.
# pymod.c reads these after import to wire up C structs.
# ---------------------------------------------------------------------------

# { 'CMD': { 'slot': (callable, min_params), ... } }
_ophion_commands: dict = {}

# [ (hook_name, callable, priority), ... ]
_ophion_hooks: list = []

# [ (name, callable, interval, once), ... ]
# once=True → one-shot timer; once=False → repeating timer.
_ophion_timers: list = []


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------

def command(cmd: str,
            handlers: list = None,
            min_params: int = 1,
            server_handler=None,
            unregistered_handler=None):
    """Register the decorated function as an IRC command handler.

    Parameters
    ----------
    cmd          Uppercase IRC command name, e.g. "HELLO".
    handlers     List of slot names the function handles.
                 Defaults to ["user", "oper"] if omitted.
    min_params   Minimum number of parameters required (enforced before
                 the handler is called; 0 = no minimum).
    server_handler
                 Separate callable for the "server" slot.  If provided it
                 overrides the decorated function for server-to-server
                 traffic, which often has different parameter semantics.
    unregistered_handler
                 Separate callable for the "unregistered" slot.

    Returns the original function unchanged so it can also be called
    directly from Python.
    """
    if handlers is None:
        handlers = ["user", "oper"]

    def decorator(fn):
        cmd_upper = cmd.upper()
        # Inject _ophion_commands into the calling module's namespace so that
        # pymod.c can read it via PyObject_GetAttrString(py_module, ...).
        caller_globals = inspect.currentframe().f_back.f_globals
        if '_ophion_commands' not in caller_globals:
            caller_globals['_ophion_commands'] = {}
        mod_cmds = caller_globals['_ophion_commands']

        if cmd_upper not in mod_cmds:
            mod_cmds[cmd_upper] = {}

        # py_cmd_dispatch() in pymod.c calls the stored callable with
        # (client_cap, source_cap, parc, parv) where the first two
        # arguments are raw PyCapsule objects wrapping struct Client*.
        # Wrap fn in a shim that converts those capsules to Client proxy
        # objects so that handlers can use the full Client API (e.g.
        # client.notice(), client.name, etc.) without receiving a bare
        # capsule that has no Python methods.
        def _make_cmd_shim(handler):
            @functools.wraps(handler)
            def _cmd_shim(client_cap, source_cap, parc, parv):
                client = Client(client_cap) if client_cap is not None else None
                source = Client(source_cap) if source_cap is not None else None
                return handler(client, source, parc, parv)
            return _cmd_shim

        for slot in handlers:
            mod_cmds[cmd_upper][slot] = (_make_cmd_shim(fn), min_params)

        if server_handler is not None:
            mod_cmds[cmd_upper]["server"] = (_make_cmd_shim(server_handler), min_params)

        if unregistered_handler is not None:
            mod_cmds[cmd_upper]["unregistered"] = (_make_cmd_shim(unregistered_handler), 0)

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            return fn(*args, **kwargs)
        return wrapper

    return decorator


def hook(name: str, priority: str = "normal"):
    """Register the decorated function as an IRC server hook handler.

    Parameters
    ----------
    name      Hook name string, e.g. "new_local_user", "channel_join".
    priority  One of "lowest", "low", "normal", "high", "highest",
              "monitor".  Default is "normal".

    Returns the original function unchanged.
    """
    def decorator(fn):
        # Inject _ophion_hooks into the calling module's namespace so that
        # pymod.c can read it via PyObject_GetAttrString(py_module, ...).
        caller_globals = inspect.currentframe().f_back.f_globals
        if '_ophion_hooks' not in caller_globals:
            caller_globals['_ophion_hooks'] = []
        caller_globals['_ophion_hooks'].append((name, fn, priority))
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def timer(interval: int, name: str = None, *, once: bool = False):
    """Register the decorated function as a periodic (or one-shot) server timer.

    Parameters
    ----------
    interval  How often to call the function, in seconds (1–86400).
    name      Unique timer name used to identify and cancel it later.
              Defaults to the decorated function's __name__.
    once      If True the timer fires exactly once then is discarded.
              Defaults to False (repeating).

    The timer is registered with the ircd event loop when the module is
    loaded and cancelled automatically when the module is unloaded.
    You can also cancel it explicitly with ophion.cancel_timer(name).

    Returns the original function unchanged so it can still be called
    directly from Python.
    """
    def decorator(fn):
        timer_name = name if name is not None else fn.__name__
        caller_globals = inspect.currentframe().f_back.f_globals
        if '_ophion_timers' not in caller_globals:
            caller_globals['_ophion_timers'] = []
        caller_globals['_ophion_timers'].append((timer_name, fn, interval, once))
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def schedule(name: str, fn, interval: int) -> None:
    """Register or replace a repeating timer.

    Parameters
    ----------
    name      Unique timer name.  If a timer with this name already
              exists it is replaced.
    fn        Callable invoked with no arguments each time the timer fires.
    interval  Repeat interval in seconds (1–86400).

    The timer is tracked in the calling module's ``_ophion_timers`` list so
    that pymod.c can cancel it automatically when the module is unloaded.
    """
    if _ircd is None:
        return
    _ircd.schedule(name, fn, interval)

    # Inject the timer entry into the CALLING MODULE's namespace so that
    # pymod.c's register_timers_from_module() can find it and add it to
    # state->registered_timers for automatic cleanup on unload.
    #
    # Using f_back.f_globals gives us the global namespace of whatever
    # function called schedule() — which is always the user module's globals,
    # regardless of call depth within that module.
    caller_globals = inspect.currentframe().f_back.f_globals
    if '_ophion_timers' not in caller_globals:
        caller_globals['_ophion_timers'] = []
    timers = caller_globals['_ophion_timers']
    for i, entry in enumerate(timers):
        if entry[0] == name:
            timers[i] = (name, fn, interval, False)
            return
    timers.append((name, fn, interval, False))


def schedule_once(name: str, fn, delay: int) -> None:
    """Register a one-shot timer that fires once after *delay* seconds.

    Parameters
    ----------
    name   Unique timer name.
    fn     Callable invoked with no arguments when the timer fires.
    delay  Delay in seconds before the first (and only) call (1–86400).

    The timer is tracked in the calling module's ``_ophion_timers`` list so
    that pymod.c can cancel it automatically when the module is unloaded.
    """
    if _ircd is None:
        return
    _ircd.schedule_once(name, fn, delay)

    caller_globals = inspect.currentframe().f_back.f_globals
    if '_ophion_timers' not in caller_globals:
        caller_globals['_ophion_timers'] = []
    timers = caller_globals['_ophion_timers']
    for i, entry in enumerate(timers):
        if entry[0] == name:
            timers[i] = (name, fn, delay, True)
            return
    timers.append((name, fn, delay, True))


def cancel_timer(name: str) -> bool:
    """Cancel a previously registered timer by name.

    Returns True if the timer was found and cancelled, False otherwise.
    """
    if _ircd is None:
        return False
    return bool(_ircd.cancel_timer(name))


def active_timers() -> list:
    """Return a list of currently active timer names (across all Python modules)."""
    if _ircd is None:
        return []
    return _ircd.active_timers()


# ---------------------------------------------------------------------------
# Helper: log / snote
# ---------------------------------------------------------------------------

def log(msg: str, level: str = "main"):
    """Write a log message through the ircd logger.

    level: "main" (default) or "server".
    """
    if _ircd is None:
        print(f"[ophion log/{level}] {msg}", file=sys.stderr)
        return
    lvl_map = {
        "main":   _ircd.L_MAIN,
        "server": _ircd.L_SERVER,
    }
    _ircd.ilog(lvl_map.get(level, _ircd.L_MAIN), msg)


def snote(msg: str):
    """Send a server notice (SNO_GENERAL) to connected operators."""
    if _ircd is None:
        print(f"[ophion snote] {msg}", file=sys.stderr)
        return
    _ircd.snote(msg)


# ---------------------------------------------------------------------------
# Client proxy
# ---------------------------------------------------------------------------

class Client:
    """Proxy for a C struct Client*.

    Instances are short-lived and only valid within the scope of the handler
    that received them.  Do not store Client objects across handler calls.
    """
    __slots__ = ("_cap",)

    def __init__(self, cap):
        self._cap = cap

    def _check(self):
        if self._cap is None:
            raise RuntimeError("Client capsule is None")

    # ------------------------------------------------------------------
    # Read-only identity attributes
    # ------------------------------------------------------------------

    @property
    def name(self) -> str:
        self._check()
        return _ircd.client_name(self._cap)

    @property
    def nick(self) -> str:
        """Alias for name (IRC nick)."""
        self._check()
        return _ircd.client_name(self._cap)

    @property
    def host(self) -> str:
        self._check()
        return _ircd.client_host(self._cap)

    @property
    def sockhost(self) -> str:
        """Real IP address / socket hostname."""
        self._check()
        return _ircd.client_sockhost(self._cap)

    @property
    def ip(self) -> str:
        """Alias for sockhost — the client's real IP address."""
        self._check()
        return _ircd.client_sockhost(self._cap)

    @property
    def info(self) -> str:
        """Real-name / GECOS field."""
        self._check()
        return _ircd.client_info(self._cap)

    @property
    def id(self) -> str:
        """UID (server-unique identifier)."""
        self._check()
        return _ircd.client_id(self._cap)

    @property
    def username(self) -> str:
        self._check()
        return _ircd.client_username(self._cap)

    @property
    def suser(self) -> str:
        """Services account name, or empty string if not logged in."""
        self._check()
        return _ircd.client_suser(self._cap)

    @property
    def server(self) -> str:
        """Name of the server this client is connected to."""
        self._check()
        return _ircd.client_server_name(self._cap)

    @property
    def realhost(self) -> str:
        """Original hostname before any dynamic vhost spoofing."""
        self._check()
        return _ircd.client_realhost(self._cap)

    @property
    def ts(self) -> int:
        """Nick timestamp (tsinfo) — Unix epoch when the nick was registered."""
        self._check()
        return _ircd.client_ts(self._cap)

    @property
    def hostmask(self) -> str:
        """Formatted nick!user@host mask."""
        self._check()
        return f"{_ircd.client_name(self._cap)}!{_ircd.client_username(self._cap)}@{_ircd.client_host(self._cap)}"

    @property
    def userhost(self) -> str:
        """Formatted user@host."""
        self._check()
        return f"{_ircd.client_username(self._cap)}@{_ircd.client_host(self._cap)}"

    # ------------------------------------------------------------------
    # Boolean predicates
    # ------------------------------------------------------------------

    @property
    def is_oper(self) -> bool:
        self._check()
        return _ircd.client_is_oper(self._cap)

    @property
    def is_server(self) -> bool:
        self._check()
        return _ircd.client_is_server(self._cap)

    @property
    def is_person(self) -> bool:
        self._check()
        return _ircd.client_is_person(self._cap)

    @property
    def is_local(self) -> bool:
        self._check()
        return _ircd.client_is_myconnect(self._cap)

    @property
    def is_service(self) -> bool:
        """True if this client is a network service (FLAGS_SERVICE set)."""
        self._check()
        return _ircd.client_is_service(self._cap)

    @property
    def is_ssl(self) -> bool:
        """True if this local client is connected via TLS/SSL."""
        self._check()
        return _ircd.client_is_ssl(self._cap)

    @property
    def is_registered(self) -> bool:
        """True if this client is a fully registered IRC user (IsPerson).

        Returns False for unregistered connections (pre-NICK/USER),
        server-to-server links, and pseudo-service clients that have not
        completed registration.
        """
        self._check()
        return _ircd.client_is_person(self._cap)

    @property
    def away(self):
        """Away message string, or None if the client is not marked away."""
        self._check()
        return _ircd.client_away(self._cap)

    @property
    def is_away(self) -> bool:
        """True if the client is currently marked away."""
        self._check()
        return _ircd.client_away(self._cap) is not None

    @property
    def caps(self) -> list:
        """List of IRCv3 capability names the client has negotiated.

        Returns an empty list for remote clients, servers, and unregistered
        connections (only local client capability bits are tracked).
        """
        self._check()
        return _ircd.client_cap_list(self._cap)

    def has_cap(self, cap_name: str) -> bool:
        """Return True if the client has negotiated the named IRCv3 capability.

        Example::

            if client.has_cap("message-tags"):
                sendto_one(client, f"@+typing=active :{me.name} TAGMSG {target}")
        """
        self._check()
        return _ircd.client_has_cap(self._cap, cap_name)

    # ------------------------------------------------------------------
    # Channel membership
    # ------------------------------------------------------------------

    def channels(self) -> list:
        """Return a list of Channel proxies for every channel this client is in."""
        self._check()
        return [Channel(cap) for cap in _ircd.client_channels(self._cap)]

    def membership_in(self, channel) -> int:
        """Return the membership flags (CHFL_*) for this client in *channel*.

        Returns -1 if the client is not a member, 0 for a plain member,
        or a bitmask of CHFL_VOICE / CHFL_CHANOP / CHFL_OWNER.

        Parameters
        ----------
        channel  A Channel proxy or a channel name string.
        """
        self._check()
        if isinstance(channel, str):
            channel = find_channel(channel)
            if channel is None:
                return -1
        return _ircd.client_membership_flags(self._cap, channel._cap)

    def is_in_channel(self, channel) -> bool:
        """Return True if this client is a member of *channel*.

        Parameters
        ----------
        channel  A Channel proxy or a channel name string.
        """
        return self.membership_in(channel) >= 0

    def is_voiced_in(self, channel) -> bool:
        """Return True if this client has +v or higher in *channel*."""
        flags = self.membership_in(channel)
        return flags >= 0 and bool(flags & (CHFL_VOICE | CHFL_CHANOP | CHFL_OWNER))

    def is_op_in(self, channel) -> bool:
        """Return True if this client is a channel operator (+o/+q) in *channel*."""
        flags = self.membership_in(channel)
        return flags >= 0 and bool(flags & (CHFL_CHANOP | CHFL_OWNER))

    # ------------------------------------------------------------------
    # Sending
    # ------------------------------------------------------------------

    def send(self, text: str):
        """Send a raw IRC protocol line to this client."""
        self._check()
        _ircd.sendto_one(self._cap, text)

    def notice(self, text: str):
        """Send a NOTICE from the server to this client."""
        self.send(f":{me.name} NOTICE {self.name} :{text}")

    def numeric(self, num: int, *args):
        """Send a numeric reply.  Formats automatically: NUMERIC nick args."""
        self.send(f":{me.name} {num:03d} {self.name} {' '.join(str(a) for a in args)}")

    def privmsg(self, source, text: str):
        """Send a PRIVMSG to this client appearing to come from *source*.

        Parameters
        ----------
        source  A Client proxy (or any object with .name, .username, .host),
                or a plain string used as the mask (e.g. "Server.name").
        text    Message body.
        """
        if isinstance(source, Client):
            mask = f"{source.name}!{source.username}@{source.host}"
        elif isinstance(source, str):
            mask = source
        else:
            mask = me.name
        self.send(f":{mask} PRIVMSG {self.name} :{text}")

    # ------------------------------------------------------------------
    # Mutating methods
    # ------------------------------------------------------------------

    def set_suser(self, account: str) -> None:
        """Set (or clear) the services account for this local client.

        Fires the account_login hook so that downstream subsystems react.

        Parameters
        ----------
        account  Account name string.  Pass an empty string "" to log out.

        Raises ValueError for remote clients, non-person clients, or
        if the account name exceeds the server's nick-length limit.
        """
        self._check()
        _ircd.client_set_suser(self._cap, account)

    def set_vhost(self, host: str) -> None:
        """Change the displayed hostname of this local client.

        Broadcasts a CHGHOST message to all channels the client is in.

        Parameters
        ----------
        host  New virtual hostname.  Must pass valid_hostname() validation.

        Raises ValueError for remote clients or invalid hostnames.
        """
        self._check()
        _ircd.client_set_vhost(self._cap, host)

    def disconnect(self, reason: str = "") -> None:
        """Disconnect this local client from the server.

        After calling this method the underlying C struct is freed;
        do not access this Client object again.

        Raises ValueError for remote clients.
        """
        self._check()
        _ircd.client_disconnect(self._cap, reason)

    def __repr__(self):
        try:
            return f"<Client {self.name!r}>"
        except Exception:
            return "<Client (invalid)>"

    def __eq__(self, other):
        if isinstance(other, Client):
            # Two proxy objects may wrap different PyCapsule instances while
            # pointing at the same struct Client*.  Compare by UID which is
            # the server-unique identifier for the lifetime of the client.
            try:
                return _ircd.client_id(self._cap) == _ircd.client_id(other._cap)
            except Exception:
                return self._cap is other._cap
        return NotImplemented

    def __hash__(self):
        try:
            return hash(_ircd.client_id(self._cap))
        except Exception:
            return id(self._cap)


# ---------------------------------------------------------------------------
# Channel proxy
# ---------------------------------------------------------------------------

class Channel:
    """Proxy for a C struct Channel*.

    Like Client, only valid within the handler scope.
    """
    __slots__ = ("_cap",)

    def __init__(self, cap):
        self._cap = cap

    def _check(self):
        if self._cap is None:
            raise RuntimeError("Channel capsule is None")

    @property
    def name(self) -> str:
        self._check()
        return _ircd.channel_name(self._cap)

    @property
    def chname(self) -> str:
        """Alias for name — traditional accessor name."""
        self._check()
        return _ircd.channel_name(self._cap)

    @property
    def topic(self) -> str:
        self._check()
        return _ircd.channel_topic(self._cap)

    @property
    def member_count(self) -> int:
        self._check()
        return _ircd.channel_member_count(self._cap)

    @property
    def modes(self) -> str:
        """Mode string for this channel, e.g. '+nts'."""
        self._check()
        return _ircd.channel_modes(self._cap)

    @property
    def ts(self) -> int:
        """Channel creation timestamp (Unix epoch)."""
        self._check()
        return _ircd.channel_ts(self._cap)

    @property
    def topic_info(self) -> str:
        """'nick!user@host' string of whoever last set the topic, or ''."""
        self._check()
        return _ircd.channel_topic_info(self._cap)

    @property
    def topic_time(self) -> int:
        """Unix timestamp when the topic was last set (0 if no topic)."""
        self._check()
        return _ircd.channel_topic_time(self._cap)

    def members(self) -> list:
        """Return a list of Client proxies for every member of this channel."""
        self._check()
        return [Client(cap) for cap in _ircd.channel_members(self._cap)]

    def local_members(self) -> list:
        """Return a list of Client proxies for locally connected members only.

        More efficient than members() when you only need to send to local clients,
        as it avoids iterating the full (global) member list.
        """
        self._check()
        return [Client(cap) for cap in _ircd.channel_local_members(self._cap)]

    def is_member(self, client) -> bool:
        """Return True if *client* is currently a member of this channel.

        Parameters
        ----------
        client  A Client proxy or a nick string.
        """
        self._check()
        if isinstance(client, str):
            client = find_client(client)
            if client is None:
                return False
        if not isinstance(client, Client):
            return False
        return _ircd.client_membership_flags(client._cap, self._cap) >= 0

    def send(self, text: str):
        """Send a raw IRC line to all local members of this channel."""
        self._check()
        _ircd.sendto_channel_local(self._cap, text)

    def kick(self, target, reason: str = "Requested", kicker=None) -> bool:
        """Kick *target* from this channel.

        Parameters
        ----------
        target   A Client proxy or nick string.  Must be a member of the channel.
        reason   Kick reason shown to other users (default "Requested").
        kicker   The Client whose hostmask appears in the KICK line.
                 Defaults to the server itself (kicker=None).

        Returns True if the kick was broadcast, False if target is not in channel.
        """
        self._check()
        if isinstance(target, str):
            target = find_client(target)
            if target is None:
                return False
        if not isinstance(target, Client):
            raise TypeError("target must be a Client proxy or nick string")
        kicker_cap = kicker._cap if isinstance(kicker, Client) else None
        return bool(_ircd.kick_from_channel(kicker_cap, target._cap, self.name, reason))

    def invite(self, target) -> bool:
        """Send an INVITE for this channel to *target*.

        Parameters
        ----------
        target  A Client proxy or nick string.  Must be a locally connected user.

        Returns True if the invite was sent, False if the client was already
        invited, is not local, or cannot be found.
        """
        self._check()
        if isinstance(target, str):
            target = find_client(target)
            if target is None:
                return False
        if not isinstance(target, Client):
            raise TypeError("target must be a Client proxy or nick string")
        return bool(_ircd.invite_to_channel(None, target._cap, self.name))

    def set_topic(self, text: str, setter: str = None) -> None:
        """Set the channel topic and notify all local members.

        Parameters
        ----------
        text    New topic text.  Automatically truncated to the server's
                TOPICLEN limit.  Pass an empty string "" to clear the topic.
        setter  String shown as the topic setter, e.g. "NickServ!svc@services"
                or just "NickServ".  Defaults to the server name.

        The change is local-only; it does not propagate to remote servers.
        """
        self._check()
        if setter is None:
            setter = me.name
        _ircd.channel_set_topic(self._cap, setter, text)

    def __repr__(self):
        try:
            return f"<Channel {self.name!r}>"
        except Exception:
            return "<Channel (invalid)>"

    def __eq__(self, other):
        if isinstance(other, Channel):
            # Two proxy objects may wrap different PyCapsule instances while
            # pointing at the same struct Channel*.  Compare by channel name
            # which is the server-unique identifier for a channel.
            try:
                return _ircd.channel_name(self._cap) == _ircd.channel_name(other._cap)
            except Exception:
                return self._cap is other._cap
        return NotImplemented

    def __hash__(self):
        try:
            return hash(_ircd.channel_name(self._cap))
        except Exception:
            return id(self._cap)


# ---------------------------------------------------------------------------
# Hook data proxy
# ---------------------------------------------------------------------------

class HookData:
    """Thin proxy wrapping the opaque hookdata* capsule.

    Attributes are extracted lazily using the appropriate _ircd unpacker
    function based on which hook fired.

    For hooks where a field naturally maps to another name (e.g. client_exit
    exposes 'target' but callers expect 'client'), aliases are provided so
    both spellings work.

    Accessing an attribute that isn't present returns None (not AttributeError)
    to allow generic handlers to probe without try/except.  Use ``in`` to check
    for a field explicitly:  ``if 'text' in data: ...``
    """

    def __init__(self, cap, hook_name: str = ""):
        self._cap       = cap
        self._hook_name = hook_name
        self._cache     = None

    def _unpack(self):
        if self._cache is not None:
            return self._cache
        if _ircd is None or self._cap is None:
            self._cache = {}
            return self._cache

        hn = self._hook_name
        try:
            if hn in ("doing_whois", "doing_whois_global",
                      "server_introduced", "channel_ban", "can_kick"):
                # These hooks pass hook_data_client (client + target + chptr + approved)
                raw = _ircd.hook_data_client(self._cap)
            elif hn in ("channel_join", "channel_part",
                        "channel_knock"):
                raw = _ircd.hook_data_channel_activity(self._cap)
            elif hn in ("privmsg_channel", "notice_channel", "tagmsg_channel"):
                raw = _ircd.hook_data_privmsg_channel(self._cap)
            elif hn in ("privmsg_user", "notice_user"):
                raw = _ircd.hook_data_privmsg_user(self._cap)
            elif hn == "account_login":
                raw = _ircd.hook_data_account_login(self._cap)
            elif hn in ("client_exit", "after_client_exit"):
                raw = _ircd.hook_data_client_exit(self._cap)
            elif hn == "umode_changed":
                raw = _ircd.hook_data_umode_changed(self._cap)
            elif hn == "channel_modes_set":
                # hook_data_channel_approval — client, chptr, target, approved,
                # dir (+1/-1), modestr, error
                raw = _ircd.hook_data_channel_approval(self._cap)
            elif hn == "client_quit":
                raw = _ircd.hook_data_client_quit(self._cap)
            else:
                # Fallback: treat first field as client pointer
                raw = _ircd.hook_data_generic(self._cap)
        except Exception:
            raw = {}

        # Wrap Client and Channel capsules in their proxy objects
        result = {}
        for k, v in raw.items():
            if v is None:
                result[k] = None
            else:
                try:
                    result[k] = _wrap_client(v)
                except (ValueError, TypeError):
                    try:
                        result[k] = _wrap_channel(v)
                    except (ValueError, TypeError):
                        result[k] = v

        # Convenience alias: client_exit stores the departing client in 'target'
        # but most hook handlers expect it in 'client'.
        if hn in ("client_exit", "after_client_exit"):
            if "client" not in result or result["client"] is None:
                result["client"] = result.get("target")

        # Convenience alias: privmsg hooks use source_p; expose as 'client' too.
        if hn in ("privmsg_channel", "notice_channel", "tagmsg_channel",
                  "privmsg_user", "notice_user", "account_login"):
            if "client" not in result or result["client"] is None:
                result["client"] = result.get("source_p")

        # umode_changed and channel_approval hooks expose 'client' directly.
        # Expose 'chptr' from channel_approval as channel alias too.
        if hn in ("channel_ban", "can_kick", "channel_modes_set"):
            if "channel" not in result:
                result["channel"] = result.get("chptr")

        self._cache = result
        return result

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._unpack().get(name)

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        elif name == "approved":
            # Write back to the underlying C hook_data struct so the ircd
            # dispatch loop sees the change.  Without this, setting
            # data.approved = 0 only modifies the Python cache dict and the
            # action being filtered is never actually blocked.
            self._unpack()[name] = value
            if _ircd is not None and self._cap is not None:
                try:
                    _ircd.hook_data_set_approved(self._cap, self._hook_name, int(value))
                except (ValueError, TypeError):
                    pass  # hook type doesn't support approved; cache-only is fine
        else:
            self._unpack()[name] = value

    def __contains__(self, name):
        return name in self._unpack()

    def keys(self):
        """Return the available field names for this hook's data."""
        return self._unpack().keys()

    def __repr__(self):
        fields = ", ".join(
            f"{k}={v!r}" for k, v in self._unpack().items() if v is not None
        )
        return f"<HookData hook={self._hook_name!r} {fields}>"


def _wrap_client(cap):
    """Return a Client proxy if cap is a client capsule, else raise ValueError."""
    if cap is None:
        return None
    _ircd.client_name(cap)
    return Client(cap)


def _wrap_channel(cap):
    """Return a Channel proxy if cap is a channel capsule, else raise ValueError."""
    if cap is None:
        return None
    _ircd.channel_name(cap)
    return Channel(cap)


# ---------------------------------------------------------------------------
# IRC API convenience functions
# ---------------------------------------------------------------------------

def sendto_one(client, text: str):
    """Send a raw IRC protocol line to one client.

    client may be a Client proxy or a raw capsule.
    """
    if _ircd is None:
        return
    cap = client._cap if isinstance(client, Client) else client
    _ircd.sendto_one(cap, text)


def sendto_channel(channel, text: str):
    """Send a raw IRC line to all local members of a channel.

    channel may be a Channel proxy or a raw capsule.
    """
    if _ircd is None:
        return
    cap = channel._cap if isinstance(channel, Channel) else channel
    _ircd.sendto_channel_local(cap, text)


def find_client(name: str):
    """Find a client by nick/UID.  Returns a Client proxy or None."""
    if _ircd is None:
        return None
    cap = _ircd.find_client(name)
    if cap is None:
        return None
    return Client(cap)


def find_named_client(name: str):
    """Find a client by nick (no UID lookup).  Returns a Client proxy or None."""
    if _ircd is None:
        return None
    cap = _ircd.find_named_client(name)
    if cap is None:
        return None
    return Client(cap)


def find_channel(name: str):
    """Find a channel by name.  Returns a Channel proxy or None."""
    if _ircd is None:
        return None
    cap = _ircd.find_channel(name)
    if cap is None:
        return None
    return Channel(cap)


def channels() -> list:
    """Return a list of Channel proxies for every channel on this server."""
    if _ircd is None:
        return []
    return [Channel(cap) for cap in _ircd.all_channels()]


def clients() -> list:
    """Return a list of Client proxies for every person (user) on the network.

    Includes remote users.  For local users only, use local_clients().
    """
    if _ircd is None:
        return []
    return [Client(cap) for cap in _ircd.all_clients()]


def local_clients() -> list:
    """Return a list of Client proxies for locally connected users."""
    if _ircd is None:
        return []
    return [Client(cap) for cap in _ircd.local_clients()]


def broadcast(text: str) -> None:
    """Send a raw IRC protocol line to every locally connected user.

    Use this for server-wide announcements.  The line must be a complete
    IRC protocol string (no trailing CRLF needed), e.g.::

        ophion.broadcast(f":{ophion.me.name} NOTICE * :Server restarting soon")
    """
    if _ircd is None:
        return
    _ircd.broadcast_local(text)


def uptime() -> int:
    """Return the number of seconds the server has been running."""
    if _ircd is None:
        return 0
    return _ircd.uptime()


def uptime_str() -> str:
    """Return a human-readable uptime string, e.g. '3d 2h 14m 07s'."""
    secs = uptime()
    d, secs = divmod(secs, 86400)
    h, secs = divmod(secs, 3600)
    m, s    = divmod(secs, 60)
    parts = []
    if d: parts.append(f"{d}d")
    if h: parts.append(f"{h}h")
    if m: parts.append(f"{m}m")
    parts.append(f"{s:02d}s")
    return " ".join(parts)


def make_msgid() -> str:
    """Generate a unique IRCv3 message-ID (``msgid`` tag value).

    The returned string is base-62 encoded and monotonically increasing,
    suitable for use in ``@msgid=<value>`` message tags.  Each call
    produces a distinct value even within the same microsecond.
    """
    if _ircd is None:
        import uuid
        return uuid.uuid4().hex
    return _ircd.make_msgid()


def server_time_now() -> str:
    """Return the current UTC time as an ISO 8601 timestamp string.

    Format: ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (millisecond resolution).
    Matches the format produced by the ``server-time`` IRCv3 module.
    """
    if _ircd is None:
        import datetime
        _now = datetime.datetime.now(datetime.timezone.utc)
        return _now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{_now.microsecond // 1000:03d}Z"
    ts = _ircd.server_time_now()
    return ts if ts is not None else ""


def sendto_channel_cap(channel, cap_name: str, text: str) -> None:
    """Send *text* to local channel members that have negotiated *cap_name*.

    Members that have not negotiated the capability are silently skipped.
    Useful for capability-conditional messages such as typing notifications
    or extended metadata that only cap-aware clients can interpret.

    Parameters
    ----------
    channel:   Channel proxy (or its raw capsule).
    cap_name:  IRCv3 capability name, e.g. ``"message-tags"``.
    text:      Raw IRC line to send (may include a ``@tags`` prefix).
    """
    if _ircd is None:
        return
    cap = channel._cap if hasattr(channel, "_cap") else channel
    _ircd.sendto_channel_cap(cap, cap_name, text)


# ---------------------------------------------------------------------------
# Pseudo-client API
# ---------------------------------------------------------------------------

class PseudoClient:
    """A phantom IRC client owned by this server with umode +S (service).

    Created by ``ophion.make_pseudo_client()``.  The client:
    * cannot be kicked from channels
    * bypasses channel moderation (bans, +m, etc.)
    * does not consume target-change slots
    * is excluded from flood limiting and ping-timeout

    Example usage in modinit() / moddeinit()::

        _bot = None

        def modinit():
            global _bot
            _bot = ophion.make_pseudo_client(
                nick="NewsBot", user="newsbot",
                host="services.local", realname="Ophion News Service",
            )
            if _bot:
                _bot.join("#news")
            return True

        def moddeinit():
            if _bot:
                _bot.exit()
    """

    def __init__(self, cap):
        self._cap = cap  # ophion.client* PyCapsule

    def _check(self):
        if self._cap is None:
            raise RuntimeError("PseudoClient has already exited")

    @property
    def name(self) -> str:
        if _ircd is None or self._cap is None:
            return ""
        return _ircd.client_name(self._cap)

    @property
    def nick(self) -> str:
        return self.name

    @property
    def id(self) -> str:
        if _ircd is None or self._cap is None:
            return ""
        return _ircd.client_id(self._cap)

    @property
    def host(self) -> str:
        if _ircd is None or self._cap is None:
            return ""
        return _ircd.client_host(self._cap)

    @property
    def username(self) -> str:
        if _ircd is None or self._cap is None:
            return ""
        return _ircd.client_username(self._cap)

    @property
    def info(self) -> str:
        if _ircd is None or self._cap is None:
            return ""
        return _ircd.client_info(self._cap)

    @property
    def is_service(self) -> bool:
        """True when this pseudo-client has umode +S (network service flag).

        Always True for pseudo-clients created by make_pseudo_client(), which
        automatically sets FLAGS_SERVICE | UMODE_SERVICE at creation time.
        """
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.client_is_service(self._cap))

    # ------------------------------------------------------------------
    # Channel operations
    # ------------------------------------------------------------------

    def join(self, channel: str) -> bool:
        """Make this pseudo-client join *channel*.  Returns True on success."""
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.pseudo_client_join(self._cap, channel))

    def part(self, channel: str, reason: str = "") -> bool:
        """Make this pseudo-client leave *channel*."""
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.pseudo_client_part(self._cap, channel, reason))

    def is_in_channel(self, channel: str) -> bool:
        """Return True if this pseudo-client is currently in *channel*."""
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.pseudo_client_is_member(self._cap, channel))

    def channels(self) -> list:
        """Return a list of Channel proxies for every channel this bot is in."""
        if _ircd is None or self._cap is None:
            return []
        return [Channel(cap) for cap in _ircd.client_channels(self._cap)]

    def voice_in(self, channel: str) -> bool:
        """Give this pseudo-client +v in *channel*.

        Returns True on success, False if the client or channel is not found.
        """
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.channel_set_voice(self._cap, channel))

    def op_in(self, channel: str) -> bool:
        """Give this pseudo-client +o (channel operator) in *channel*.

        Returns True on success, False if the client or channel is not found
        or the client is not a member of the channel.
        """
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.channel_set_op(self._cap, channel))

    def deop_in(self, channel: str) -> bool:
        """Remove +o (and +q) from this pseudo-client in *channel*.

        Returns True on success, False if the client is not found or is
        not a member of the channel.
        """
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.channel_remove_op(self._cap, channel))

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------

    def send(self, text: str):
        """Send a raw IRC protocol line directly to this pseudo-client's output.

        Rarely needed; prefer privmsg() for sending to users/channels.
        """
        if _ircd is None or self._cap is None:
            return
        _ircd.sendto_one(self._cap, text)

    def privmsg(self, target: str, text: str) -> bool:
        """Send a PRIVMSG from this pseudo-client to *target* (nick or #channel)."""
        if _ircd is None or self._cap is None:
            return False
        return bool(_ircd.pseudo_client_privmsg(self._cap, target, text))

    def notice(self, target: str, text: str) -> None:
        """Send a NOTICE from this pseudo-client to *target* (nick or #channel).

        Parameters
        ----------
        target  Nick or channel name string.
        text    Notice body.
        """
        if _ircd is None or self._cap is None:
            return
        n = self.name
        h = self.host
        u = self.username
        tgt_client = find_client(target) if not target.startswith(("#", "&")) else None
        chan = find_channel(target) if target.startswith(("#", "&")) else None
        line = f":{n}!{u}@{h} NOTICE {target} :{text}"
        if chan is not None:
            _ircd.sendto_channel_local(chan._cap, line)
        elif tgt_client is not None:
            _ircd.sendto_one(tgt_client._cap, line)

    def numeric(self, target_client, num: int, *args):
        """Send a numeric reply from this pseudo-client to *target_client*.

        Parameters
        ----------
        target_client  A Client proxy.
        num            Numeric code (e.g. 001).
        *args          Parameters appended after the target nick.
        """
        if _ircd is None or self._cap is None:
            return
        if isinstance(target_client, Client):
            _ircd.sendto_one(target_client._cap,
                             f":{self.name} {num:03d} {target_client.name} "
                             f"{' '.join(str(a) for a in args)}")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def exit(self, reason: str = "Service unloaded") -> None:
        """Remove this pseudo-client from the network."""
        if _ircd is None or self._cap is None:
            return
        _ircd.exit_pseudo_client(self._cap)
        self._cap = None

    def as_client(self):
        """Return a Client proxy for this pseudo-client (same underlying pointer).

        Useful for passing to APIs that expect a Client.
        Warning: the Client proxy becomes invalid after exit() is called.
        """
        if self._cap is None:
            return None
        return Client(self._cap)

    def __repr__(self):
        return f"<PseudoClient {self.name!r}>"


def make_pseudo_client(nick: str, user: str, host: str,
                       realname: str) -> "PseudoClient | None":
    """Create a phantom local client owned by this server.

    Returns a :class:`PseudoClient` instance on success, or ``None`` if
    the nick is already in use.  The client is automatically marked as a
    network service (umode ``+Si``) and has no real socket.

    Call ``client.exit()`` in ``moddeinit()`` to clean up.
    """
    if _ircd is None:
        return None
    cap = _ircd.make_pseudo_client(nick, user, host, realname)
    if cap is None:
        return None
    return PseudoClient(cap)


# ---------------------------------------------------------------------------
# Server info object
# ---------------------------------------------------------------------------

class _Me:
    """Read-only proxy for the local server (me struct)."""

    @property
    def name(self) -> str:
        return _ircd.me_name() if _ircd else "localhost"

    @property
    def id(self) -> str:
        return _ircd.me_id() if _ircd else "000"

    def __repr__(self):
        return f"<Server {self.name!r}>"


me = _Me()

# ---------------------------------------------------------------------------
# Expose a thin HookData factory for pymod.c to use via Python eval
# (not normally called directly from user code)
# ---------------------------------------------------------------------------

def _make_hookdata(cap, hook_name):
    """Called by pymod.c (indirectly) — not part of the public API."""
    return HookData(cap, hook_name)
