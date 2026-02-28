Oper privileges
===============

These are specified in ``privset{}`` blocks.  The system uses four namespaces:

- ``oper:``    — actions the operator may perform
- ``auspex:``  — information the operator may see or reveal
- ``mode:``    — modes/behaviors the operator may enable on themselves
- ``snomask:`` — server-notice masks the operator may set

See ``doc/reference.conf`` for example ``privset{}`` blocks.


oper: action privileges
-----------------------

oper:general
~~~~~~~~~~~~

Baseline oper abilities — most general commands that historically came with
``+o``.  Also required for the ``SVCPAUSE`` and ``SVCRESUME`` commands.

oper:admin
~~~~~~~~~~

Server administrator.  Grants the ability to load and unload modules and
access admin-level information.  Does **not** by itself set ``umode +a``
(the visible admin badge); add ``mode:admin`` to the privset for that.

To create a *hidden* administrator (all admin powers, no visible ``+a``
badge), grant ``oper:admin`` without ``mode:admin``.

oper:kill_local
~~~~~~~~~~~~~~~

Allows using ``KILL`` to disconnect users on this server.

oper:kill_global
~~~~~~~~~~~~~~~~

Allows using ``KILL`` on users connected to any server on the network.
Implies ``oper:kill_local``.

oper:ban_host
~~~~~~~~~~~~~

Allows using ``KLINE`` and ``DLINE`` to ban users by ``user@host`` mask or
IP address.

oper:ban_remove
~~~~~~~~~~~~~~~

Allows using ``UNKLINE`` and ``UNDLINE`` to remove host/IP bans.

oper:ban_name
~~~~~~~~~~~~~

Allows using ``XLINE`` and ``UNXLINE`` to ban users by realname (gecos).

oper:ban_global
~~~~~~~~~~~~~~~

Grants the ability to use the ``ON <server>`` argument of
``DLINE``/``KLINE``/``XLINE``/``RESV`` and their ``UN*`` counterparts to
set and remove bans on remote servers, and to use the server argument of
``REHASH``.

This is only permitted if the oper may perform the action locally **and** the
remote server has a matching ``shared{}`` block.

.. note:: If a ``cluster{}`` block is present, bans are sent remotely even
          if the oper does not have ``oper:ban_global``.

oper:resv
~~~~~~~~~

Allows using ``RESV``/``UNRESV`` and changing the channel modes ``+L``
and ``+P``.

oper:routing
~~~~~~~~~~~~

Allows using the third argument of ``CONNECT`` to instruct another server to
connect somewhere, and using ``SQUIT`` with a non-locally-connected target.

oper:rehash
~~~~~~~~~~~

Allows using the ``REHASH`` command to reload configuration files or clear
certain lists.

oper:die
~~~~~~~~

Allows using ``DIE`` and ``RESTART`` to shut down or restart the server.

oper:operwall
~~~~~~~~~~~~~

Allows using the ``OPERWALL`` command to broadcast a message to all opers.
Also required to subscribe to ``EVENT OPERWALL`` notifications via the event
system (``EVENT ADD OPERWALL``).

``OPERWALL`` messages are delivered exclusively through the event system;
there is no separate umode for receiving them.

oper:mass_notice
~~~~~~~~~~~~~~~~

Allows using server-name (``$$mask``) and hostname (``$#mask``) masks in
``NOTICE``/``PRIVMSG`` to broadcast to all matching users, and allows using
the ``WALLOPS`` command.

oper:spy
~~~~~~~~

Allows using ``/mode !#channel``, ``/whois !nick``, ``/who !#channel``,
``/chantrace !#channel``, ``/topic !#channel``, ``/who !mask``,
``/masktrace !user@host :gecos`` and ``/scan umodes +modes-modes global
list`` to see through secret channels, invisible users, etc.

All operspy usage is dispatched as ``EVENT OPERSPY`` notifications
(delivered network-wide) and optionally logged.  Opers with ``oper:spy``
may subscribe to ``EVENT OPERSPY`` to monitor all operspy activity.

oper:grant
~~~~~~~~~~

Allows using the ``GRANT`` command to modify another oper's privilege set.

oper:privs
~~~~~~~~~~

Allows using ``/stats o/O`` and shows the privset name in ``/whois`` output.

oper:testline
~~~~~~~~~~~~~

Allows using the ``/testline`` and ``/testgecos`` commands.

oper:cmodes
~~~~~~~~~~~

Allows setting channel modes ``+L`` (channel limit propagation) and ``+P``
(permanent channel), which are otherwise restricted to opers.

oper:dehelper
~~~~~~~~~~~~~

Allows using the ``DEHELPER`` command to remove helpop status from a user.
Provided by ``extensions/helpops``.

oper:extendchans
~~~~~~~~~~~~~~~~

Allows using the ``EXTENDCHANS`` command to temporarily raise the channel
count limit for a user.  Provided by ``extensions/m_extendchans``.


auspex: visibility privileges
------------------------------

auspex:oper
~~~~~~~~~~~

Allows the oper to see through oper hiding — they see all opers in
``/stats p`` and the oper's real status in ``/whois``, even if
``mode:hidden`` is set or ``hide_opers`` is configured.

auspex:hostname
~~~~~~~~~~~~~~~

Reveals real hostnames and IP addresses that would otherwise be hidden by
IP cloaking or vhosts.

auspex:umodes
~~~~~~~~~~~~~

Allows seeing other users' user modes (e.g. in ``/whois``).

auspex:cmodes
~~~~~~~~~~~~~

Shows privileged channel modes that would otherwise be hidden from
non-members.


mode: self-applicable mode/behavior privileges
----------------------------------------------

mode:admin
~~~~~~~~~~

Allows the oper to set ``umode +a``, which marks them as a visible server
administrator in ``/whois``.  Combine with ``oper:admin`` for a fully
visible administrator::

    privset "admin" {
        privs = oper:admin, mode:admin, oper:die, oper:rehash, ...;
    };

An oper with ``oper:admin`` but **without** ``mode:admin`` has full admin
powers but does not receive the ``+a`` badge — a *hidden administrator*.
This replaces the old ``oper:hidden_admin`` privilege.

mode:hidden
~~~~~~~~~~~

Hides the oper from ``/stats p`` (visible only to opers with
``auspex:oper``).  Designed for automated bots that should not appear in
the oper list shown to users.

mode:god
~~~~~~~~

Allows the oper to activate god mode (``umode +G``).  When god mode is
enabled the oper can:

- Join any channel regardless of bans, keys, invite-only, limits, or other
  restrictions.
- Change any channel mode even without being a member or having channel-op
  status.
- Kick any user from any channel.
- Send to any channel regardless of moderation (``+m``, ``+n``) or bans.
- Modify any channel PROP (property) from outside the channel.
- Modify any channel ACCESS entry from outside the channel.

All god mode actions are logged to the oper snomask (``+s``/``+g``) for
auditing.  The access level granted by god mode is subject to the oper's
configured channel ceiling (see ``mode:auto_op`` and ``mode:auto_admin``
below).

Provided by the ``m_ircx_oper_godmode`` module.

mode:auto_op
~~~~~~~~~~~~

When this privilege is present **without** ``mode:auto_admin``, the oper
automatically joins channels with ``+o`` (channel-operator) when
``oper_auto_op = yes`` in ``ircd.conf``.

This also sets the oper's **channel access ceiling** to ``CHFL_CHANOP``.
Even in god mode (``+G``), this oper cannot:

- Grant or remove ``+q`` (channel-owner) status from any user.
- Perform any operation requiring owner-level (``CHFL_OWNER``) access.
- Exceed chanop level when modifying channel properties (PROPs).

They can still kick users, set ``+o``/``+v``/``+b``, and do all other
chanop-level operations.

IRC server admins (``IsAdmin``) are **never** subject to this ceiling.

Provided by the ``m_ircx_oper_godmode`` module.

mode:auto_admin
~~~~~~~~~~~~~~~

When this privilege is present, the oper automatically joins channels with
``+q`` (channel-owner, prefix ``.``) when ``oper_auto_op = yes`` in
``ircd.conf``.  This gives full ``CHFL_OWNER`` channel access with no
ceiling.

``mode:auto_admin`` overrides ``mode:auto_op`` if both are present.

Not required if the global ``oper_auto_op = yes`` and the oper does not
have ``mode:auto_op`` (the default level without any per-oper override is
already ``+q``).

Provided by the ``m_ircx_oper_godmode`` module.

Example privset configuration::

    privset "chanop_oper" {
        privs = oper:kill_local, oper:routing, mode:auto_op;
    };

    privset "server_admin" {
        extends = "chanop_oper";
        privs = mode:god, mode:auto_admin;
    };

mode:override
~~~~~~~~~~~~~

Allows the oper to set ``umode +p``, enabling channel override — the oper
can join and speak in channels regardless of restrictions while ``+p`` is
set.  Override expires after a configured timeout.

Provided by ``extensions/override``.

mode:anonkill
~~~~~~~~~~~~~

Allows the oper to set ``umode +K``.  While ``+K`` is active, ``KILL``
quit messages show ``SYSTEM`` instead of the operator's nick, similar to
Microsoft Exchange Chat / IRCX behavior.

Provided by ``modules/m_ircx_anonkill``.

mode:operpeace
~~~~~~~~~~~~~~

Confers the benefits of channel mode ``+M`` (operpeace) on this oper — they
cannot be kicked by non-opers in channels where ``+M`` is set.

Provided by ``extensions/chm_operpeace``.

mode:servnotice
~~~~~~~~~~~~~~~

Allows the oper to set ``umode +s`` (server notices).  When
``oper_only_umodes`` includes ``+s``, only opers with this privilege may
set it.

mode:helpops
~~~~~~~~~~~~

Allows the oper to set ``umode +H`` (helpops status), listing them in the
helper roster visible via ``/stats h``.

Provided by ``extensions/helpops``.


snomask: server-notice mask privileges
---------------------------------------

snomask:nick_changes
~~~~~~~~~~~~~~~~~~~~

Allows using snomask ``+n`` to see local client nick changes.  This is
designed for monitor bots.
