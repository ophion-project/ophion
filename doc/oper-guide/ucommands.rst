User Commands
=============

Standard IRC commands are not listed here. Several of the commands in
the operator commands chapter can also be used by normal users.

ACCEPT
------

::

   ACCEPT nick, -nick, ...

Adds or removes users from your accept list for umode +g and +R. Users
are automatically removed when they quit, split or change nick.

::

   ACCEPT *

Lists all users on your accept list.

Support of this command is indicated by the ``CALLERID`` token in
``RPL_ISUPPORT`` (005); the optional parameter indicates the letter of the
“only allow accept users to send private messages” umode, otherwise +g.
In charybdis this is always +g.

CNOTICE
-------

::

   CNOTICE nick channel :text

Providing you are opped (+o) or voiced (+v) in channel, and nick is a
member of channel, ``CNOTICE`` generates a ``NOTICE`` towards nick.

``CNOTICE`` bypasses any anti-spam measures in place. If you get “Targets
changing too fast, message dropped”, you should probably use this
command, for example sending a notice to every user joining a certain
channel.

As of charybdis 3.1, ``NOTICE`` automatically behaves as ``CNOTICE`` if you are
in a channel fulfilling the conditions.

Support of this command is indicated by the ``CNOTICE`` token in
``RPL_ISUPPORT`` (005).

CPRIVMSG
--------

::

   CPRIVMSG nick channel :text

Providing you are opped (+o) or voiced (+v) in channel, and nick is a
member of channel, ``CPRIVMSG`` generates a ``PRIVMSG`` towards nick.

``CPRIVMSG`` bypasses any anti-spam measures in place. If you get “Targets
changing too fast, message dropped”, you should probably use this
command.

As of charybdis 3.1, ``PRIVMSG`` automatically behaves as ``CPRIVMSG`` if you
are in a channel fulfilling the conditions.

Support of this command is indicated by the ``CPRIVMSG`` token in
``RPL_ISUPPORT`` (005).

FINDFORWARDS
------------

::

   FINDFORWARDS channel

.. note:: This command is only available if the ``m_findforwards.so``
          extension is loaded.

Displays which channels forward to the given channel (via cmode +y). If
there are very many channels the list will be truncated.

You must be a channel operator on the channel or an IRC operator to use
this command.

HELP
----

::

   HELP [topic]

Displays help information. topic can be ``INDEX``, ``CREDITS``, ``UMODE``, ``CMODE``,
``SNOMASK`` or a command name.

There are separate help files for users and opers. Opers can use ``UHELP``
to query the user help files.

IDENTIFY
--------

::

   IDENTIFY parameters...

.. note:: This command is only available if the ``m_identify.so``
          extension is loaded.

Sends an identify command to either NickServ or ChanServ. If the first
parameter starts with #, the command is sent to ChanServ, otherwise to
NickServ. The word ``IDENTIFY``, a space and all parameters are concatenated
and sent as a ``PRIVMSG`` to the service. If the service is not online or
does not have umode +S set, no message will be sent.

The exact syntax for this command depends on the services package in
use.

KNOCK
-----

::

   KNOCK channel

Requests an invite to the given channel. The channel must be locked
somehow (``+ikl``), must not be ``+p``, and you may not be banned or quieted.
Also, this command is rate limited.

When the IRCX modes module is loaded, KNOCK additionally requires that
the channel has ``+u`` (KNOCK) mode set. Without ``+u``, the KNOCK request
is rejected -- this allows channel operators to opt-in to receiving
knock notifications per the IRCX draft specification.

If successful, all channel operators will receive a 710 numeric. The
recipient field of this numeric is the channel.

Support of this command is indicated by the ``KNOCK`` token in ``RPL_ISUPPORT``
(005).

MONITOR
-------

Server side notify list. This list contains nicks. When a user connects,
quits with a listed nick or changes to or from a listed nick, you will
receive a 730 numeric if the nick went online and a 731 numeric if the
nick went offline.

Support of this command is indicated by the ``MONITOR`` token in
``RPL_ISUPPORT`` (005); the parameter indicates the maximum number of
nicknames you may have in your monitor list.

You may only use this command once per second.

More details can be found in ``doc/monitor.txt`` in the source
distribution.

::

   MONITOR + nick, ...

Adds nicks to your monitor list. You will receive 730 and 731 numerics
for the nicks.

::

   MONITOR - nick, ...

Removes nicks from your monitor list. No output is generated for this
command.

::

   MONITOR C

Clears your monitor list. No output is generated for this command.

::

   MONITOR L

Lists all nicks on your monitor list, using 732 numerics and ending with
a 733 numeric.

::

   MONITOR S

Shows status for all nicks on your monitor list, using 730 and 731
numerics.

IRCv3 commands
~~~~~~~~~~~~~~

The following commands are provided by IRCv3 modules. They require
the corresponding client capability to be negotiated before use.

TAGMSG
------

::

   TAGMSG <target>

.. note:: This command requires the ``message-tags`` client capability
          and is provided by the ``cap_message_tags`` module.

Sends a message to the target (channel or user) that carries only
message tags and no text body. This is used by features like typing
indicators (``+draft/typing``) that need to send metadata without
a visible message.

TAGMSG respects all normal channel permissions: you must be able to
send to the channel (checked via ``can_send()``), and the usual
flood control and target-change limits apply.

Channel operators and voiced users can send TAGMSG to channels with
``+n`` (no external messages) or ``+m`` (moderated) as they would with
PRIVMSG.

SETNAME
-------

::

   SETNAME :<new realname>

.. note:: This command requires the ``setname`` client capability
          and is provided by the ``m_setname`` module.

Changes the client's realname (GECOS) field. The new realname must
not exceed ``REALLEN`` characters.

The change is broadcast to all users sharing a channel with the
sender who have negotiated the ``setname`` capability. The change is
also propagated to other servers via ENCAP.

If the realname is too long, the server replies with a ``FAIL``
standard reply::

   :server FAIL SETNAME INVALID_REALNAME :Realname is too long

CHATHISTORY
-----------

::

   CHATHISTORY <subcommand> <target> <reference> <limit>

.. note:: This command requires the ``draft/chathistory`` client
          capability and is provided by the ``m_chathistory`` module.

Retrieves message history for a channel or private message
conversation. Results are delivered inside a ``batch`` of type
``chathistory``.

**Subcommands:**

``LATEST <target> * <limit>``
    Retrieves the most recent messages for the target.

``LATEST <target> timestamp=<ts> <limit>``
    Retrieves messages newer than the given timestamp.

``BEFORE <target> timestamp=<ts> <limit>``
    Retrieves messages older than the given timestamp.

``AFTER <target> timestamp=<ts> <limit>``
    Retrieves messages newer than the given timestamp.

``AROUND <target> timestamp=<ts> <limit>``
    Retrieves messages centered around the given timestamp.

``BETWEEN <target> timestamp=<ts1> timestamp=<ts2> <limit>``
    Retrieves messages between two timestamps.

``TARGETS timestamp=<ts1> timestamp=<ts2> <limit>``
    Lists targets (channels/users) with recent history.

Timestamps use the ISO 8601 format ``YYYY-MM-DDTHH:MM:SS.sssZ``.
The server stores up to 100 messages per target in memory. The
maximum limit per request is 100.

The server advertises ``CHATHISTORY=100`` and ``MSGREFTYPES=timestamp``
in ISUPPORT (005).

MARKREAD
--------

::

   MARKREAD <target> [timestamp=<ISO 8601>]

.. note:: This command requires the ``draft/read-marker`` client
          capability and is provided by the ``m_read_marker`` module.

Queries or sets the read-marker position for a channel or private
conversation, allowing clients to synchronise the last-read position
across multiple sessions.

Without a timestamp parameter, the server replies with the stored
marker (or ``*`` if none is stored). With a timestamp, the server
updates the marker. Timestamps are monotonically increasing; stale
updates are ignored and the server replies with the newer stored value.

On channel JOIN the server automatically sends a MARKREAD to clients
that have negotiated the capability.

Markers are stored in-memory per-connection and cleared on disconnect.

IRCX user commands
~~~~~~~~~~~~~~~~~~

The following commands are provided by IRCX modules and are available
to all users (unless otherwise noted). These implement functionality
defined in the IRCX draft specification (draft-pfenning-irc-extensions-04).

AUTH
----

::

   AUTH <mechanism> <sequence> [token]

IRCX authentication command. Provides an alternative authentication
mechanism to the standard ``PASS`` command, supporting extensible
authentication via SASL-like mechanisms.

Provided by the ``m_ircx_auth`` module.

CREATE
------

::

   CREATE <channel> [modes]

Creates a channel with the specified initial modes. Unlike ``JOIN``,
``CREATE`` will fail if the channel already exists, ensuring the creator
gets the intended initial state. The creator is granted channel operator
status.

Provided by the ``m_ircx_create`` module.

LISTX
------

::

   LISTX [filter[,filter...]]

Extended channel listing command per the IRCX specification. Returns
channel information in an extended format including channel modes, member
count, creation timestamp, topic timestamp, and topic text.

Multiple filters may be combined as a comma-separated list; **all** filters
must match for a channel to appear in the output.

Channels with ``+h`` (HIDDEN) mode are excluded from ``LISTX`` output for
non-members. Channels with ``+s`` (SECRET) are excluded as per standard
IRC behaviour.

**Available filters:**

``>N``
    Channel has more than N members.

``<N``
    Channel has fewer than N members.

``C>N``
    Channel was created more than N seconds ago.

``C<N``
    Channel was created less than N seconds ago.

``T>N``
    Topic was set more than N seconds ago.

``T<N``
    Topic was set less than N seconds ago.

``TOPICONLY``
    Only list channels that currently have a topic set.

``#pattern``
    Channel name matches the given glob pattern (e.g. ``#chat*``).
    Patterns without a ``#`` prefix are also accepted (e.g. ``dev*``).

**Examples:**

::

    LISTX                            list all visible channels
    LISTX >5                         more than 5 members
    LISTX >5,TOPICONLY               more than 5 members with a topic
    LISTX TOPICONLY,#dev*            channels named #dev* with a topic
    LISTX C>3600,<100                created over an hour ago, under 100 members
    LISTX T<300                      topic set within the last 5 minutes

**Replies:**

``811 RPL_LISTXSTART``
    Sent before the first list entry.

``812 RPL_LISTXENTRY`` *channel modes membercount creationts topicts :topic*
    One reply per matching channel. ``topicts`` is ``0`` if no topic is set.

``813 RPL_LISTXPICS`` *channel :pics-label*
    Sent immediately after the ``812`` for a channel if that channel has
    a ``PICS`` content-rating property set.

``816 RPL_LISTXTRUNC``
    Sent if the result was truncated at the server's ``max_listx`` limit.

``817 RPL_LISTXEND``
    Sent after all entries have been delivered.

Provided by the ``m_ircx_listx`` module.

MODEX
------

::

   MODEX <channel> [+|-<MODENAME> ...]
   MODEX <channel>,<nick> [+|-<MODENAME> ...]

Queries or sets channel and member modes using human-readable IRCX mode
names instead of single-letter IRC mode characters. Mode changes are
applied via the core channel mode engine and propagated to the network
as ordinary ``MODE`` messages.

With no mode argument, lists the currently active modes by name (one
``806`` reply per active mode name, followed by ``807``).

**Channel mode names:**

=============  ====  =============================================
Name           Mode  Notes
=============  ====  =============================================
PUBLIC         --    Clears all visibility flags (PRIVATE/HIDDEN/SECRET)
PRIVATE        +p
HIDDEN         +h    Requires ``m_ircx_modes``
SECRET         +s
MODERATED      +m
TOPICOP        +t
INVITEONLY     +i
NOEXTERN       +n
KNOCK          +u    Requires ``m_ircx_modes``
AUTHONLY       +a    Requires ``m_ircx_modes``
NOFORMAT       +f    Requires ``m_ircx_modes``
CLONEABLE      +d    Requires ``m_ircx_modes``
AUDITORIUM     +x    Requires ``m_ircx_auditorium``
NOWHISPER      +w    Requires ``m_ircx_whisper``
REGISTERED     +r    Oper-only
SERVICE        +z    Oper-only
CLONE          +E    Oper-only
=============  ====  =============================================

``+PUBLIC`` removes all IRCX visibility flags from the channel.
``PUBLIC``, ``PRIVATE``, ``HIDDEN``, and ``SECRET`` are mutually exclusive
per the IRCX specification.

**Member mode names** (``<channel>,<nick>`` form):

=======  ====
Name     Mode
=======  ====
OWNER    +q
HOST     +o
VOICE    +v
=======  ====

**Examples:**

::

    MODEX #chat                         list channel modes by name
    MODEX #chat +MODERATED -TOPICOP     set moderated, unset topic-ops-only
    MODEX #chat +PUBLIC                 clear all visibility flags
    MODEX #chat,Alice                   list Alice's member modes
    MODEX #chat,Alice +HOST             give Alice chanop (+o) by name

**Replies:**

``806 RPL_MODEXLIST`` *<target> :<space-separated mode names>*
    Lists the active named modes for the target. One reply per mode name
    when listing; combined into a single reply for mode-set operations.

``807 RPL_MODEXEND`` *<target> :End of modes*
    Sent after the mode list.

Provided by the ``m_ircx_modex`` module.

PROP
----

::

   PROP <target> [key [value]]
   PROP <target> *

IRCX property system. Allows getting, setting, and listing properties
on channels and users.

``PROP <target>``
    List all properties on the target (channel or user).

``PROP <target> *``
    List all properties on the target (explicit wildcard).

``PROP <target> <key>``
    Get the value of a specific property.

``PROP <target> <key> <value>``
    Set a property value on the target.

``PROP <target> <key> :``
    Clear/delete a property.

**Channel properties** (via ``m_ircx_prop_channel_builtins``):
    ``TOPIC``, ``MEMBERCOUNT``, ``CREATION`` -- read-only computed properties,
    plus any custom properties set via ``PROP``.

**User profile properties** (via ``m_ircx_prop_user_profile``):
    ``URL``, ``GENDER``, ``PICTURE``, ``LOCATION``, ``BIO``, ``REALNAME``,
    ``EMAIL`` -- users can only set their own profile properties. Maximum
    200 characters per value.

**Microsoft Comic Chat properties** (via ``m_ircx_comic``):
    ``MCC`` (character data, max 1024 chars), ``MCCGUID`` (character GUID,
    max 64 chars), ``MCCEX`` (expression/gesture data). These enable
    Microsoft Comic Chat/Microsoft Chat character metadata support.

**Channel keys** (via ``m_ircx_prop_ownerkey`` / ``m_ircx_prop_opkey``):
    ``OWNERKEY`` and ``OPKEY`` -- special channel access properties that grant
    channel-owner (+q) or chanop (+o) on join when the correct key is supplied.

Provided by the ``m_ircx_prop`` module and its sub-modules.

WHISPER
-------

::

   WHISPER <channel> <nick> :<message>

Sends a private message to a specific member of a channel, routed
through the channel context. The message is visible only to the
target user. Both the sender and target must be members of the
channel.

If the channel has ``+w`` (NOWHISPER) mode set, ``WHISPER`` is disabled
for that channel.

Provided by the ``m_ircx_whisper`` module.

ACCESS
------

::

   ACCESS <channel> ADD <level> <mask> [ttl]
   ACCESS <channel> DELETE <mask>
   ACCESS <channel> LIST
   ACCESS <channel> CLEAR <level>

IRCX channel access list management. Provides a persistent, structured
access control system for channels, separate from the traditional ban/
exception/invex lists.

**Access levels:**

``OWNER``
    Channel owner. Full control including the ability to manage other
    owners.

``HOST``
    Channel host (operator equivalent). Can manage the channel,
    kick users, and set modes.

``VOICE``
    Automatic voice on join.

``DENY``
    Denied access. User cannot join the channel. Entry is linked to
    the channel ban list (``+b``).

``GRANT``
    Granted access. User can bypass channel join restrictions. Entry
    is linked to the channel invex list (``+I``).

``QUIET``
    Muted. User can join and appear in ``/NAMES`` but cannot send to
    the channel. Entry is linked to the quiet list (``+Z``).

**Override behaviour:**

An access entry overrides the corresponding channel join restriction
based on the entry's privilege level:

==========  ====================================================
Level       Restrictions overridden
==========  ====================================================
OWNER       ``+b``, ``+k``, ``+i``, ``+l``, ``+j``, ``+r``
HOST        ``+b``, ``+k``, ``+i``, ``+l``, ``+j``
VOICE       ``+b``
==========  ====================================================

**TTL (time-to-live):**

The optional ``ttl`` argument to ``ADD`` specifies an expiry time in seconds.
When the TTL expires, the entry is automatically removed. Omit ``ttl`` for
a permanent entry.

Provided by the ``m_ircx_access`` module.
