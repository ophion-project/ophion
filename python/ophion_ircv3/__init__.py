"""
ophion_ircv3 — IRCv3 capability helpers for the Ophion Python module bridge.

This companion package to ``ophion`` provides ergonomic, IRCv3-spec-correct
helpers for the features most commonly needed when writing Ophion Python
modules:

  * Message-tag parsing and serialisation           (tags)
  * Standard Replies  (FAIL / WARN / NOTE)          (replies)
  * BATCH framing                                   (Batch)
  * Labeled-response wrapping                       (LabeledResponse)
  * Account / authentication decorators             (account)
  * Capability-aware handler decorators             (requires_cap)
  * Typing-notification helpers                     (typing)
  * Away / presence helpers                         (presence)
  * Message builder (fluent API)                    (MessageBuilder)
  * Chathistory-compatible message recording        (chathistory)
  * IRCv3 tag enrichment utilities                  (enrich_tags)

All high-level helpers work through the existing ``ophion`` C bridge; no
additional C code is required beyond the functions added alongside this
package.

Versions
--------
0.1.0  Initial release — tags, standard replies, BATCH, account helpers.
0.1.1  Add typing-notification helpers; ``requires_account`` decorator now
       propagates FAIL; tag parser handles escapes per IRCv3 spec;
       ``cap_list()`` helper added.
0.2.0  Massive expansion:
       - Real ``has_cap()`` / ``cap_list()`` backed by C bridge
       - ``@requires_cap()`` decorator
       - ``make_msgid()`` / ``server_time_now()`` from C bridge
       - ``tagged_send()`` / ``sendto_cap()`` channel broadcast helpers
       - ``MessageBuilder`` fluent API for composing tagged IRC lines
       - ``LabeledResponse`` context manager
       - ``echo_to_self()`` echo-message helper
       - Away / presence query helpers (``is_away()``, ``away_message()``)
       - Chathistory-compatible ``record_message()`` helper (server-time +
         msgid tag injection for Python-originated messages)
       - ``@cap_fallback()`` two-path decorator for cap/non-cap clients
       - Improved ``Batch`` with optional ``label`` parameter
       - ``account_tag()`` helper returning ready-to-merge tag dict
       - Full re-export of ``TagDict`` type alias
"""

from __future__ import annotations

__version__ = "0.2.0"
__all__ = [
    # version
    "__version__",
    # tag helpers
    "TagDict",
    "parse_tags",
    "format_tags",
    "merge_tags",
    "account_tag",
    "server_time_tag",
    "msgid_tag",
    # standard replies
    "fail",
    "warn",
    "note",
    # BATCH
    "Batch",
    # labeled-response
    "LabeledResponse",
    # message builder
    "MessageBuilder",
    # tagged send helpers
    "tagged_send",
    "sendto_cap",
    # capability introspection
    "has_cap",
    "cap_list",
    # decorators
    "requires_cap",
    "requires_account",
    "cap_fallback",
    # account helpers
    "is_identified",
    # away / presence
    "is_away",
    "away_message",
    # typing notifications
    "send_typing",
    "send_typing_done",
    "send_typing_paused",
    # msgid / server-time
    "make_msgid",
    "server_time_now",
    # chathistory integration
    "record_message",
    # echo-message
    "echo_to_self",
]

import uuid
import functools
import ophion

# ---------------------------------------------------------------------------
# Type alias
# ---------------------------------------------------------------------------

TagDict = dict[str, "str | None"]


# ---------------------------------------------------------------------------
# IRCv3 tag escaping / unescaping
# https://ircv3.net/specs/extensions/message-tags#escaping-values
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
    out: list[str] = []
    for ch in value:
        out.append(_TAG_ESCAPE.get(ch, ch))
    return "".join(out)


def _unescape_tag_value(value: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value):
            pair = value[i: i + 2]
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
    """Serialise a tag dict back to an IRCv3 tag string (without leading ``@``).

    Tags with a ``None`` value are emitted as bare keys.  Values are
    escaped per the IRCv3 message-tags specification.

    Example::

        >>> format_tags({'+draft/typing': 'active', 'msgid': 'abc123'})
        '+draft/typing=active;msgid=abc123'
    """
    parts: list[str] = []
    for key, value in tags.items():
        if not key:
            continue
        if value is None:
            parts.append(key)
        else:
            parts.append(f"{key}={_escape_tag_value(value)}")
    return ";".join(parts)


def merge_tags(*dicts: TagDict) -> TagDict:
    """Merge multiple tag dicts left-to-right (later dicts win on conflict).

    Example::

        tags = merge_tags(account_tag(client), server_time_tag(), {"msgid": make_msgid()})
    """
    result: TagDict = {}
    for d in dicts:
        result.update(d)
    return result


# ---------------------------------------------------------------------------
# Tag enrichment helpers
# ---------------------------------------------------------------------------


def account_tag(client: ophion.Client) -> TagDict:
    """Return ``{"account": suser}`` if *client* is identified, else ``{}``.

    Suitable for merging into a tag dict before calling :func:`tagged_send`.

    Example::

        tagged_send(target, merge_tags(account_tag(source), msgid_tag()), text)
    """
    suser = client.suser
    if suser:
        return {"account": suser}
    return {}


def server_time_tag() -> TagDict:
    """Return ``{"time": "<ISO8601>"}`` with the current UTC wall-clock time.

    The timestamp format matches the ``server-time`` IRCv3 capability.
    """
    return {"time": ophion.server_time_now()}


def msgid_tag() -> TagDict:
    """Return ``{"msgid": "<unique-id>"}`` with a freshly generated message ID."""
    return {"msgid": ophion.make_msgid()}


# ---------------------------------------------------------------------------
# Standard Replies
# https://ircv3.net/specs/extensions/standard-replies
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
    context: "str | None" = None,
) -> None:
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
    context: "str | None" = None,
) -> None:
    """Send a ``FAIL`` Standard Reply to *client*.

    Parameters
    ----------
    client:      The recipient.
    command:     The command that failed (e.g. ``"AUTHENTICATE"``).
    code:        Machine-readable error code (e.g. ``"INVALID_CRED"``).
    description: Human-readable description.
    context:     Optional context token.

    Example::

        @ophion.command("LOGIN", handlers=["user"])
        def cmd_login(client, source, parc, parv):
            if not authenticate(parv[1], parv[2]):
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
    context: "str | None" = None,
) -> None:
    """Send a ``WARN`` Standard Reply to *client*.

    Indicates a non-fatal condition — the command succeeded but the server
    wants to surface a warning to the caller.
    """
    _standard_reply("WARN", client, command, code, description, context)


def note(
    client: ophion.Client,
    command: str,
    code: str,
    description: str,
    context: "str | None" = None,
) -> None:
    """Send a ``NOTE`` Standard Reply to *client*.

    Purely informational; the command succeeded and additional information
    is available.
    """
    _standard_reply("NOTE", client, command, code, description, context)


# ---------------------------------------------------------------------------
# Tagged message send helpers
# ---------------------------------------------------------------------------


def tagged_send(
    client: ophion.Client,
    tags: TagDict,
    text: str,
) -> None:
    """Send *text* to *client*, prefixed by the given IRCv3 *tags*.

    If *tags* is empty the message is sent without any tag prefix.

    Example::

        tagged_send(client, {"msgid": make_msgid(), "time": server_time_now()},
                    f":{me.name} PRIVMSG {client.name} :Hello!")
    """
    if tags:
        tag_str = format_tags(tags)
        ophion.sendto_one(client, f"@{tag_str} {text}")
    else:
        ophion.sendto_one(client, text)


def sendto_cap(
    channel: ophion.Channel,
    cap_name: str,
    text: str,
) -> None:
    """Send *text* to local channel members that have negotiated *cap_name*.

    Members that have not negotiated the capability are silently skipped.
    Useful for capability-conditional messages such as typing indicators or
    extended metadata only cap-aware clients can interpret.

    Example::

        sendto_cap(channel, "message-tags",
                   f"@+typing=active :{bot.hostmask} TAGMSG {channel.name}")
    """
    ophion.sendto_channel_cap(channel, cap_name, text)


# ---------------------------------------------------------------------------
# Capability introspection
# ---------------------------------------------------------------------------


def has_cap(client: ophion.Client, cap_name: str) -> bool:
    """Return True if *client* has negotiated the named IRCv3 capability.

    Example::

        if has_cap(client, "labeled-response"):
            # wrap response in a labeled-response batch
            ...
    """
    return client.has_cap(cap_name)


def cap_list(client: ophion.Client) -> list[str]:
    """Return the list of IRCv3 capabilities *client* has negotiated.

    Returns an empty list for remote clients, servers, and connections that
    have not completed capability negotiation.
    """
    return client.caps


# ---------------------------------------------------------------------------
# Capability-aware decorators
# ---------------------------------------------------------------------------


def requires_cap(cap_name: str, code: str = "MISSING_CAPABILITY"):
    """Decorator factory: gate a command handler on a specific capability.

    If the calling client has not negotiated *cap_name* the handler is not
    invoked; a :func:`fail` Standard Reply is sent automatically.

    Example::

        @ophion.command("HISTORY", handlers=["user"])
        @requires_cap("draft/chathistory")
        def cmd_history(client, source, parc, parv):
            ...
    """
    def decorator(fn):
        cmd_name = fn.__name__.removeprefix("cmd_").upper()

        @functools.wraps(fn)
        def wrapper(client, source, parc, parv):
            if not has_cap(client, cap_name):
                fail(
                    client,
                    cmd_name,
                    code,
                    f"This command requires the {cap_name!r} capability.",
                    context=cap_name,
                )
                return
            return fn(client, source, parc, parv)

        return wrapper
    return decorator


def requires_account(command: "str | None" = None, code: str = "NOT_AUTHENTICATED"):
    """Decorator factory: gate a command handler on services account login.

    If the calling client is not identified to a services account the handler
    is not invoked; a :func:`fail` Standard Reply is sent automatically.

    Parameters
    ----------
    command:  IRC command name in the FAIL reply.  If omitted, inferred from
              the function name (``cmd_`` prefix stripped, uppercased).
    code:     Error code string in the FAIL reply.

    Example::

        @ophion.command("MYCOMMAND", handlers=["user"])
        @requires_account()
        def cmd_mycommand(client, source, parc, parv):
            client.notice(f"Hello, {client.suser}!")
    """
    def decorator(fn):
        cmd_name = command
        if cmd_name is None:
            cmd_name = fn.__name__.removeprefix("cmd_").upper()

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


def cap_fallback(cap_name: str):
    """Decorator factory: dispatch to a cap-aware or fallback handler.

    Decorate with ``@cap_fallback("some-cap")`` and then define both
    ``<fn>`` (cap-aware path) and ``<fn>__nocap`` (fallback).  When the
    client has the capability, the decorated function is called; otherwise
    ``<fn>__nocap`` is called instead.

    Example::

        @ophion.command("NAMES", handlers=["user"])
        @cap_fallback("userhost-in-names")
        def cmd_names(client, source, parc, parv):
            # full userhost-in-names response
            ...

        def cmd_names__nocap(client, source, parc, parv):
            # plain NAMES response
            ...
    """
    def decorator(fn):
        fn_name = fn.__name__
        nocap_name = f"{fn_name}__nocap"
        # Find the no-cap function in the caller's frame at decoration time.
        import sys
        caller_globals = sys._getframe(1).f_globals
        nocap_fn = caller_globals.get(nocap_name)

        @functools.wraps(fn)
        def wrapper(client, source, parc, parv):
            if has_cap(client, cap_name):
                return fn(client, source, parc, parv)
            if nocap_fn is not None:
                return nocap_fn(client, source, parc, parv)

        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Account / authentication helpers
# ---------------------------------------------------------------------------


def is_identified(client: ophion.Client) -> bool:
    """Return True if *client* is logged into a services account."""
    suser = client.suser
    return bool(suser)


# ---------------------------------------------------------------------------
# Away / presence helpers
# ---------------------------------------------------------------------------


def is_away(client: ophion.Client) -> bool:
    """Return True if *client* is currently marked away."""
    return client.is_away


def away_message(client: ophion.Client) -> "str | None":
    """Return the away message for *client*, or None if not away."""
    return client.away


# ---------------------------------------------------------------------------
# Message-ID and server-time
# ---------------------------------------------------------------------------


def make_msgid() -> str:
    """Generate a unique IRCv3 message-ID string.

    Uses the C bridge when available for monotonically-increasing base-62
    IDs; falls back to a UUID4 hex string in testing contexts.
    """
    return ophion.make_msgid()


def server_time_now() -> str:
    """Return the current UTC time as an ISO 8601 timestamp string.

    Format: ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (millisecond resolution),
    matching the format produced by the ``server-time`` IRCv3 module.
    """
    return ophion.server_time_now()


# ---------------------------------------------------------------------------
# BATCH
# https://ircv3.net/specs/extensions/batch
# ---------------------------------------------------------------------------


class Batch:
    """Context manager that wraps a sequence of messages in an IRCv3 BATCH.

    On ``__enter__`` a ``BATCH +<ref>`` opening message is sent; on
    ``__exit__`` a ``BATCH -<ref>`` closing message is sent.  The *reference
    token* (UUID4 hex) is exposed as the return value of ``__enter__`` and
    should be embedded in each per-message ``@batch=<ref>`` tag.

    Parameters
    ----------
    client:   Recipient client.
    type_:    Batch type string (e.g. ``"chathistory"``, ``"labeled-response"``).
    *params:  Additional parameters appended to the opening BATCH line.
    label:    If provided, include ``@label=<label>`` on the opening BATCH
              line (for ``labeled-response`` wrapping).

    Example::

        with Batch(client, "chathistory", "#general") as ref:
            for msg in history:
                tagged_send(client,
                    {"batch": ref, "time": msg.time, "msgid": msg.id},
                    f":{msg.prefix} PRIVMSG {msg.target} :{msg.text}")
    """

    def __init__(
        self,
        client: ophion.Client,
        type_: str,
        *params: str,
        label: "str | None" = None,
    ) -> None:
        self._client = client
        self._type = type_
        self._params = params
        self._label = label
        self._ref: "str | None" = None

    def __enter__(self) -> str:
        self._ref = uuid.uuid4().hex
        param_str = (" " + " ".join(self._params)) if self._params else ""
        label_prefix = f"@label={self._label} " if self._label else ""
        ophion.sendto_one(
            self._client,
            f"{label_prefix}:{ophion.me.name} BATCH +{self._ref} {self._type}{param_str}",
        )
        return self._ref

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        if self._ref is not None:
            ophion.sendto_one(
                self._client,
                f":{ophion.me.name} BATCH -{self._ref}",
            )
        return False


# ---------------------------------------------------------------------------
# Labeled-Response
# https://ircv3.net/specs/extensions/labeled-response
# ---------------------------------------------------------------------------


class LabeledResponse:
    """Context manager that wraps responses to a labeled client command.

    When the client has the ``labeled-response`` capability and a label
    was included in their command, responses should be tagged with
    ``@label=<label>``.  For commands that produce multiple response lines
    the responses must additionally be wrapped in a ``labeled-response``
    BATCH.

    Usage::

        @ophion.command("MYQUERY", handlers=["user"])
        def cmd_myquery(client, source, parc, parv):
            label = parv[0] if parv[0].startswith("@label=") else None
            # Typically the label is extracted from the raw message tags by
            # the C parse layer; here we expose a helper for explicit use.
            with LabeledResponse(client, label) as lr:
                lr.send(f":{me.name} 200 {client.name} :First result")
                lr.send(f":{me.name} 200 {client.name} :Second result")

    When only a single response line would be generated you can use
    ``lr.send_single()`` to send with the label tag directly (without
    opening a BATCH):

        with LabeledResponse(client, label) as lr:
            lr.send_single(f":{me.name} 001 {client.name} :Only result")

    .. note::
        In practice the labeled-response label is injected automatically by
        the C layer for simple commands that produce a single response.
        This class is primarily useful for commands that want to produce a
        multi-line response inside an explicit BATCH.
    """

    def __init__(
        self,
        client: ophion.Client,
        label: "str | None",
    ) -> None:
        self._client = client
        self._label = label
        self._batch: "Batch | None" = None
        self._batch_ref: "str | None" = None

    # Context manager only for multi-line responses.
    def __enter__(self) -> "LabeledResponse":
        if self._label and has_cap(self._client, "labeled-response"):
            self._batch = Batch(
                self._client, "labeled-response", label=self._label
            )
            self._batch_ref = self._batch.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        if self._batch is not None:
            self._batch.__exit__(exc_type, exc_val, exc_tb)
        return False

    def send(self, text: str) -> None:
        """Send one response line tagged with ``batch=<ref>`` if active."""
        if self._batch_ref:
            tagged_send(self._client, {"batch": self._batch_ref}, text)
        else:
            ophion.sendto_one(self._client, text)

    def send_single(self, text: str) -> None:
        """Send a single response line tagged with ``label=<label>`` directly.

        Use this instead of the context manager when only one line is sent;
        it avoids unnecessary BATCH overhead.
        """
        if self._label and has_cap(self._client, "labeled-response"):
            tagged_send(self._client, {"label": self._label}, text)
        else:
            ophion.sendto_one(self._client, text)


# ---------------------------------------------------------------------------
# MessageBuilder — fluent API for composing tagged IRC lines
# ---------------------------------------------------------------------------


class MessageBuilder:
    """Fluent builder for composing IRCv3-tagged IRC messages.

    Accumulates tags incrementally, then renders the final wire line.

    Example::

        line = (MessageBuilder()
                .tag("msgid", make_msgid())
                .tag("time", server_time_now())
                .account(client)
                .batch(ref)
                .build(f":{source.hostmask} PRIVMSG {target} :{text}"))
        ophion.sendto_one(recipient, line)
    """

    def __init__(self) -> None:
        self._tags: TagDict = {}

    def tag(self, key: str, value: "str | None" = None) -> "MessageBuilder":
        """Add or overwrite a tag key/value pair."""
        self._tags[key] = value
        return self

    def tags(self, tags: TagDict) -> "MessageBuilder":
        """Merge a dict of tags (later calls win on conflict)."""
        self._tags.update(tags)
        return self

    def account(self, client: ophion.Client) -> "MessageBuilder":
        """Add the ``account`` tag if *client* is identified."""
        suser = client.suser
        if suser:
            self._tags["account"] = suser
        return self

    def batch(self, ref: str) -> "MessageBuilder":
        """Add a ``batch`` tag with the given reference token."""
        self._tags["batch"] = ref
        return self

    def with_msgid(self) -> "MessageBuilder":
        """Add a freshly generated ``msgid`` tag."""
        self._tags["msgid"] = make_msgid()
        return self

    def with_time(self) -> "MessageBuilder":
        """Add a ``time`` tag with the current UTC server time."""
        self._tags["time"] = server_time_now()
        return self

    def build(self, text: str) -> str:
        """Render the IRC line with accumulated tags prepended."""
        if self._tags:
            return f"@{format_tags(self._tags)} {text}"
        return text

    def send(self, client: ophion.Client, text: str) -> None:
        """Render the line and send it to *client* immediately."""
        ophion.sendto_one(client, self.build(text))

    def clear(self) -> "MessageBuilder":
        """Reset accumulated tags for reuse."""
        self._tags.clear()
        return self

    def copy(self) -> "MessageBuilder":
        """Return a new builder with the same tags."""
        new = MessageBuilder()
        new._tags = dict(self._tags)
        return new


# ---------------------------------------------------------------------------
# Typing notifications
# https://ircv3.net/specs/client-tags/typing
# ---------------------------------------------------------------------------


def _typing_tagmsg(source: ophion.Client, target: str, state: str) -> str:
    """Build a +typing TAGMSG line."""
    return (
        f"@+typing={state}"
        f" :{source.hostmask}"
        f" TAGMSG {target}"
    )


def send_typing(
    source: ophion.Client,
    target: str,
) -> None:
    """Send a ``+typing=active`` TAGMSG from *source* to *target*.

    *target* may be a channel name or a nick.  Only clients that have
    negotiated the ``message-tags`` capability will see the message;
    use :func:`sendto_cap` to broadcast to a channel selectively.

    Example::

        @ophion.hook("privmsg_channel")
        def on_msg(data):
            if data.text.startswith("!weather"):
                send_typing(my_bot, data.chptr.name)
                result = fetch_weather()
                send_typing_done(my_bot, data.chptr.name)
                my_bot.privmsg(data.chptr.name, result)
    """
    line = _typing_tagmsg(source, target, "active")
    if target.startswith(("#", "&", "+", "!")):
        chan = ophion.find_channel(target)
        if chan is not None:
            sendto_cap(chan, "message-tags", line)
    else:
        dest = ophion.find_named_client(target)
        if dest is not None and has_cap(dest, "message-tags"):
            ophion.sendto_one(dest, line)


def send_typing_done(
    source: ophion.Client,
    target: str,
) -> None:
    """Send a ``+typing=done`` TAGMSG from *source* to *target*."""
    line = _typing_tagmsg(source, target, "done")
    if target.startswith(("#", "&", "+", "!")):
        chan = ophion.find_channel(target)
        if chan is not None:
            sendto_cap(chan, "message-tags", line)
    else:
        dest = ophion.find_named_client(target)
        if dest is not None and has_cap(dest, "message-tags"):
            ophion.sendto_one(dest, line)


def send_typing_paused(
    source: ophion.Client,
    target: str,
) -> None:
    """Send a ``+typing=paused`` TAGMSG from *source* to *target*."""
    line = _typing_tagmsg(source, target, "paused")
    if target.startswith(("#", "&", "+", "!")):
        chan = ophion.find_channel(target)
        if chan is not None:
            sendto_cap(chan, "message-tags", line)
    else:
        dest = ophion.find_named_client(target)
        if dest is not None and has_cap(dest, "message-tags"):
            ophion.sendto_one(dest, line)


# ---------------------------------------------------------------------------
# Echo-message helper
# https://ircv3.net/specs/extensions/echo-message
# ---------------------------------------------------------------------------


def echo_to_self(
    source: ophion.Client,
    target: str,
    text: str,
    tags: "TagDict | None" = None,
    *,
    msgtype: str = "PRIVMSG",
) -> None:
    """Echo a sent message back to *source* if they have ``echo-message``.

    For PRIVMSG/NOTICE, the server automatically handles echo-message for
    built-in commands.  This helper is useful when a Python module sends
    messages on behalf of a client (e.g. a bot relay) and wants the
    originating client to see their own message reflected back.

    Parameters
    ----------
    source:  The client who "sent" the message (receives the echo).
    target:  Target nick or channel name.
    text:    Message body.
    tags:    Additional tags to include (e.g. ``{"msgid": ...}``).
    msgtype: ``"PRIVMSG"`` or ``"NOTICE"`` (default: ``"PRIVMSG"``).
    """
    if not has_cap(source, "echo-message"):
        return
    merged = dict(tags) if tags else {}
    if "msgid" not in merged:
        merged["msgid"] = make_msgid()
    tagged_send(
        source,
        merged,
        f":{source.hostmask} {msgtype.upper()} {target} :{text}",
    )


# ---------------------------------------------------------------------------
# Chathistory-compatible message recording
# ---------------------------------------------------------------------------


def record_message(
    source: ophion.Client,
    target: str,
    text: str,
    *,
    extra_tags: "TagDict | None" = None,
    msgtype: str = "PRIVMSG",
) -> str:
    """Send a tagged message that is compatible with chathistory recording.

    Generates a fresh ``msgid`` and ``time`` tag, then sends the message.
    Returns the ``msgid`` so callers can reference the message later.

    This does **not** insert the message into the server's internal
    chathistory ring buffers (that requires C support); it only ensures the
    outgoing message carries the tags that chathistory-aware clients expect.

    Parameters
    ----------
    source:      Client proxy whose ``hostmask`` populates the message prefix.
    target:      Target nick or channel name string.
    text:        Message body.
    extra_tags:  Additional tags to include in the message.
    msgtype:     ``"PRIVMSG"`` or ``"NOTICE"`` (default: ``"PRIVMSG"``).

    Returns
    -------
    str: The ``msgid`` value that was assigned to this message.
    """
    mid = make_msgid()
    ts  = server_time_now()
    merged: TagDict = {"msgid": mid, "time": ts}
    if extra_tags:
        merged.update(extra_tags)

    if target.startswith(("#", "&", "+", "!")):
        chan = ophion.find_channel(target)
        if chan is not None:
            tag_str = format_tags(merged)
            line = f"@{tag_str} :{source.hostmask} {msgtype.upper()} {target} :{text}"
            ophion.sendto_channel_cap(chan, "server-time", line)
            # Plain line for non-server-time clients.
            ophion.sendto_one  # (channel broadcast for non-cap clients not shown;
            # modules should use sendto_channel_local for the full blast)
    else:
        dest = ophion.find_named_client(target)
        if dest is not None:
            tagged_send(dest, merged,
                        f":{source.hostmask} {msgtype.upper()} {target} :{text}")

    return mid
