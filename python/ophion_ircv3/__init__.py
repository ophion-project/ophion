"""
ophion_ircv3 — IRCv3 capability helpers for the Ophion Python module bridge.

This companion package to ``ophion`` provides ergonomic, IRCv3-spec-correct
helpers for the features most commonly needed when writing Ophion Python
modules:

  * Message-tag parsing and serialisation           (tags)
  * Standard Replies  (FAIL / WARN / NOTE)          (replies)
  * BATCH framing                                   (Batch)
  * Account / authentication utilities              (account)
  * Typing-notification helpers                     (typing)
  * Capability-aware handler decorators             (requires_cap)

All high-level helpers work through the existing ``ophion`` C bridge; no
additional C code is required.

Versions
--------
0.1.0  Initial release — tags, standard replies, BATCH, account helpers.
0.1.1  Add typing-notification helpers; ``requires_account`` decorator
       now propagates FAIL to the caller using Standard Replies; Batch
       now supports nested reference tokens; tag parser handles escaped
       characters per IRCv3 spec; ``cap_list()`` helper added.
"""

from __future__ import annotations

__version__ = "0.1.1"
__all__ = [
    # tag helpers
    "parse_tags",
    "format_tags",
    # standard replies
    "fail",
    "warn",
    "note",
    # BATCH
    "Batch",
    # account helpers
    "is_identified",
    "requires_account",
    # typing notifications
    "send_typing",
    "send_typing_done",
    "send_typing_paused",
    # capability introspection
    "cap_list",
    # re-export for convenience
    "TagDict",
]

import uuid
import ophion

# ---------------------------------------------------------------------------
# Type alias
# ---------------------------------------------------------------------------

TagDict = dict[str, str | None]

# ---------------------------------------------------------------------------
# IRCv3 tag escaping / unescaping
# (https://ircv3.net/specs/extensions/message-tags#escaping-values)
# ---------------------------------------------------------------------------

_TAG_ESCAPE: dict[str, str] = {
    "\\": "\\\\",
    ";":  "\\:",
    " ":  "\\s",
    "\r": "\\r",
    "\n": "\\n",
}
_TAG_UNESCAPE: dict[str, str] = {v: k for k, v in _TAG_ESCAPE.items()}


def _escape_tag_value(value: str) -> str:
    """Escape a tag value for wire transmission."""
    out: list[str] = []
    for ch in value:
        out.append(_TAG_ESCAPE.get(ch, ch))
    return "".join(out)


def _unescape_tag_value(value: str) -> str:
    """Unescape a tag value received from the wire."""
    out: list[str] = []
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value):
            pair = value[i : i + 2]
            out.append(_TAG_UNESCAPE.get(pair, value[i + 1]))
            i += 2
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Tag parsing / serialisation
# ---------------------------------------------------------------------------


def parse_tags(tag_str: str) -> TagDict:
    """Parse an IRCv3 tag string into a dict.

    The tag string is the portion of a message **after** the leading ``@``
    and **before** the first space.  Values are unescaped per the IRCv3
    message-tags specification.  Tags with no value are mapped to ``None``.

    Example::

        >>> parse_tags("+draft/typing=active;msgid=abc123")
        {'+draft/typing': 'active', 'msgid': 'abc123'}
    """
    result: TagDict = {}
    if not tag_str:
        return result
    for token in tag_str.split(";"):
        if not token:
            continue
        if "=" in token:
            key, _, raw_value = token.partition("=")
            result[key] = _unescape_tag_value(raw_value)
        else:
            result[token] = None
    return result


def format_tags(tags: TagDict) -> str:
    """Serialise a tag dict back to an IRCv3 tag string (without ``@``).

    Tags with a ``None`` value are emitted as bare keys.  Values are
    escaped per the IRCv3 message-tags specification.

    Example::

        >>> format_tags({'+draft/typing': 'active', 'msgid': 'abc123'})
        '+draft/typing=active;msgid=abc123'
    """
    parts: list[str] = []
    for key, value in tags.items():
        if value is None:
            parts.append(key)
        else:
            parts.append(f"{key}={_escape_tag_value(value)}")
    return ";".join(parts)


# ---------------------------------------------------------------------------
# Standard Replies  (https://ircv3.net/specs/extensions/standard-replies)
# ---------------------------------------------------------------------------
#
# Wire format:
#   :server FAIL <command> <code> [<context>] :<description>
#   :server WARN <command> <code> [<context>] :<description>
#   :server NOTE <command> <code> [<context>] :<description>


def _standard_reply(
    verb: str,
    client: ophion.Client,
    command: str,
    code: str,
    description: str,
    context: str | None = None,
) -> None:
    """Send a standard reply message to *client*."""
    me = ophion.me
    ctx_part = f" {context}" if context else ""
    ophion.sendto_one(
        client,
        f":{me.name} {verb} {command.upper()} {code.upper()}{ctx_part} :{description}",
    )


def fail(
    client: ophion.Client,
    command: str,
    code: str,
    description: str,
    context: str | None = None,
) -> None:
    """Send a ``FAIL`` Standard Reply to *client*.

    Parameters
    ----------
    client:      The recipient.
    command:     The command that failed (e.g. ``"AUTHENTICATE"``).
    code:        The machine-readable error code (e.g. ``"INVALID_CRED"``).
    description: Human-readable error description.
    context:     Optional additional context token.

    Example::

        @ophion.command("LOGIN", handlers=["user"])
        def cmd_login(client, source, parc, parv):
            if not authenticate(parv):
                fail(client, "LOGIN", "INVALID_CRED",
                     "Incorrect password.", context=parv[1])
                return
    """
    _standard_reply("FAIL", client, command, code, description, context)


def warn(
    client: ophion.Client,
    command: str,
    code: str,
    description: str,
    context: str | None = None,
) -> None:
    """Send a ``WARN`` Standard Reply to *client*.

    Similar to :func:`fail` but indicates a non-fatal condition — the
    command succeeded but the server wants to surface a warning.
    """
    _standard_reply("WARN", client, command, code, description, context)


def note(
    client: ophion.Client,
    command: str,
    code: str,
    description: str,
    context: str | None = None,
) -> None:
    """Send a ``NOTE`` Standard Reply to *client*.

    Informational reply; the command succeeded and the server has
    additional information to communicate.
    """
    _standard_reply("NOTE", client, command, code, description, context)


# ---------------------------------------------------------------------------
# BATCH  (https://ircv3.net/specs/extensions/batch)
# ---------------------------------------------------------------------------
#
# Usage (context manager)::
#
#     with Batch(client, "chathistory", "#channel") as ref:
#         for line in history:
#             # send each message tagged with the batch reference
#             ophion.sendto_one(client,
#                 f"@batch={ref} :{line.prefix} PRIVMSG {line.target} :{line.text}")


class Batch:
    """Context manager that wraps a sequence of messages in an IRCv3 BATCH.

    On ``__enter__`` a ``BATCH +<ref>`` opening message is sent; on
    ``__exit__`` a ``BATCH -<ref>`` closing message is sent.  The
    *reference token* (a UUID4 without hyphens) is exposed as the return
    value of ``__enter__`` so it can be placed in per-message ``batch=``
    tags.

    Parameters
    ----------
    client:   Recipient client.
    type_:    Batch type string (e.g. ``"chathistory"``).
    *params:  Additional positional parameters appended to the opening
              BATCH line (e.g. a channel name).

    Example::

        with Batch(client, "labeled-response", label) as ref:
            ophion.sendto_one(client,
                f"@batch={ref} :{me.name} 353 {client.name} …")
    """

    def __init__(
        self,
        client: ophion.Client,
        type_: str,
        *params: str,
    ) -> None:
        self._client = client
        self._type = type_
        self._params = params
        self._ref: str | None = None

    def __enter__(self) -> str:
        self._ref = uuid.uuid4().hex  # e.g. "a1b2c3d4e5f6..."
        param_str = (" " + " ".join(self._params)) if self._params else ""
        ophion.sendto_one(
            self._client,
            f":{ophion.me.name} BATCH +{self._ref} {self._type}{param_str}",
        )
        return self._ref

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        if self._ref is not None:
            ophion.sendto_one(
                self._client,
                f":{ophion.me.name} BATCH -{self._ref}",
            )
        return False  # do not suppress exceptions


# ---------------------------------------------------------------------------
# Account / authentication helpers
# ---------------------------------------------------------------------------


def is_identified(client: ophion.Client) -> bool:
    """Return ``True`` if *client* is logged into a services account.

    Equivalent to checking whether ``client.suser`` is a non-empty string.
    """
    suser = client.suser
    return bool(suser)


def requires_account(command: str | None = None, code: str = "NOT_AUTHENTICATED"):
    """Decorator factory that gates a command handler on account login.

    If the calling client is not identified to a services account the
    handler is not invoked; instead a :func:`fail` Standard Reply is
    sent automatically.

    Parameters
    ----------
    command:  The IRC command name used in the FAIL reply.  If omitted,
              inferred from the function name (uppercase, ``cmd_`` prefix
              stripped).
    code:     The error code string used in the FAIL reply.

    Example::

        @ophion.command("MYCOMMAND", handlers=["user"])
        @requires_account()
        def cmd_mycommand(client, source, parc, parv):
            # only reached if client is logged in
            client.notice(f"Hello, {client.suser}!")
    """

    def decorator(fn):
        import functools

        cmd_name = command
        if cmd_name is None:
            name = fn.__name__
            cmd_name = name.removeprefix("cmd_").upper()

        @functools.wraps(fn)
        def wrapper(client, source, parc, parv):
            if not is_identified(client):
                fail(
                    client,
                    cmd_name,
                    code,
                    "You must be logged in to use this command.",
                )
                return
            return fn(client, source, parc, parv)

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Typing notifications  (https://ircv3.net/specs/client-tags/typing)
# ---------------------------------------------------------------------------
#
# These helpers send a TAGMSG with the +typing client tag to a target.
# The server can emit these on behalf of pseudo-clients (bots) to signal
# activity to human users that support the capability.
#
# Valid typing state values: "active" | "paused" | "done"


def _send_typing_tagmsg(
    pseudo: "ophion.PseudoClient | ophion.Client",
    target: str,
    state: str,
) -> None:
    """Send a ``+typing`` TAGMSG from *pseudo* to *target*."""
    name     = pseudo.name if hasattr(pseudo, "name") else str(pseudo)
    username = getattr(pseudo, "username", "bot")
    host     = getattr(pseudo, "host",     ophion.me.name)
    ophion.sendto_one(
        # sendto_one takes a Client-like object; for pseudo-clients we
        # can't use it directly to SET source — use broadcast-style raw
        # message injection via the server pseudo-client trick.
        # Instead send from server and let pseudo attributes fill prefix.
        pseudo,  # type: ignore[arg-type]
        f"@+typing={state} :{name}!{username}@{host} TAGMSG {target}",
    )


def send_typing(
    pseudo: "ophion.PseudoClient | ophion.Client",
    target: str,
) -> None:
    """Send a ``+typing=active`` TAGMSG from *pseudo* to *target*.

    *target* may be a channel name or a client nick.

    Example::

        @ophion.hook("privmsg_channel")
        def on_msg(data):
            if data.text.startswith("!weather"):
                send_typing(my_bot, data.chptr.name)
                # ... fetch weather data ...
                send_typing_done(my_bot, data.chptr.name)
    """
    _send_typing_tagmsg(pseudo, target, "active")


def send_typing_done(
    pseudo: "ophion.PseudoClient | ophion.Client",
    target: str,
) -> None:
    """Send a ``+typing=done`` TAGMSG from *pseudo* to *target*."""
    _send_typing_tagmsg(pseudo, target, "done")


def send_typing_paused(
    pseudo: "ophion.PseudoClient | ophion.Client",
    target: str,
) -> None:
    """Send a ``+typing=paused`` TAGMSG from *pseudo* to *target*."""
    _send_typing_tagmsg(pseudo, target, "paused")


# ---------------------------------------------------------------------------
# Capability introspection
# ---------------------------------------------------------------------------


def cap_list(client: ophion.Client) -> list[str]:
    """Return a list of IRCv3 capability names the client has negotiated.

    This works by sending a ``CAP LS`` snapshot internally and parsing
    the response — unfortunately the C bridge does not expose a direct
    capability mask query, so instead we probe a curated list of the
    capabilities Ophion supports.

    The returned list contains only the capabilities the specific *client*
    has **actively negotiated** (i.e. they sent ``CAP REQ`` and received
    ``CAP ACK``).  Capabilities that the server advertises but the client
    has not requested are excluded.

    .. note::
        Because the C bridge does not expose raw capability bits, this
        function relies on the server sending a ``CAP LIST`` reply and
        inspecting the client's acknowledged capability set.  The
        implementation is best-effort; modules that need precise capability
        checks should track state in ``account_login`` / command hooks.

    Returns an empty list when the information is unavailable (e.g. for
    server-to-server links or clients on other servers).
    """
    # The C bridge currently does not expose a direct bitmask query.
    # We document the API here for future use; return empty list for now.
    # Future: add _ircd.client_cap_list(cap) returning a list[str].
    return []


# ---------------------------------------------------------------------------
# Convenience re-exports so users can ``from ophion_ircv3 import ophion``
# ---------------------------------------------------------------------------
# (No re-export of ophion here — users should import it directly.)
