Server config file format
=========================

General format
~~~~~~~~~~~~~~

The config file consists of a series of BIND-style blocks. Each block
consists of a series of values inside it which pertain to configuration
settings that apply to the given block.

Several values take lists of values and have defaults preset inside
them. Prefix a keyword with a tilde (``~``) to override the default and
disable it.

A line may also be a .include directive, which is of the form::

  .include "file"

and causes file to be read in at that point, before the rest of
the current file is processed. Relative paths are first tried relative
to ``PREFIX`` and then relative to ``ETCPATH`` (normally ``PREFIX``/etc).

Anything from a ``#`` to the end of a line is a comment. Blank lines are
ignored. C-style comments are also supported.

Specific blocks and directives
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Not all configuration blocks and directives are listed here, only the
most common ones. More blocks and directives will be documented in later
revisions of this manual.

loadmodule directive
--------------------

::

   loadmodule "text";

Loads a module into the IRCd. Core modules are automatically loaded
on startup. Extension modules in the ``extensions/`` directory must be
loaded explicitly via ``loadmodule`` or ``modules { module = ...; }``
directives to enable optional features.

If Ophion was built with Python 3 support (``-Dpython=auto`` or
``-Dpython=enabled``), Python modules (``.py`` files) in
``{prefix}/modules/python/`` can also be loaded:

::

   loadmodule "m_example.py";

Python modules support runtime load/unload/reload via the same oper
commands as C modules::

   /MODLOAD m_example.py
   /MODUNLOAD m_example.py
   /MODRELOAD m_example.py

See ``doc/technical/pymod.txt`` for the Python module bridge architecture
and the ``python_modules/`` directory in the source tree for a working
example.

serverinfo {} block
-------------------

::

   serverinfo {
        name = "text";
        sid = "text";
        description = "text";
        network_name = "text";
        network_desc = "text";
        hub = boolean;
        vhost = "text";
        vhost6 = "text";
        ssl_cert = "path";
        ssl_private_key = "path";
        ssl_dh_params = "path";
        ssl_cipher_list = "text";
        ssl_client_cert = boolean;
        ssld_count = number;
   };

The serverinfo {} block defines the core operational parameters of the
IRC server.

**serverinfo {} variables**

name
    The name of the IRC server that you are configuring. This must
    contain at least one dot. It is not necessarily equal to any DNS
    name. This must be unique on the IRC network.

sid
    A unique ID which describes the server. This consists of one digit
    and two characters which can be digits or letters.

description
    A user-defined field of text which describes the IRC server. This
    information is used in ``/links`` and ``/whois`` requests. Geographical
    location information could be a useful use of this field, but most
    administrators put a witty saying inside it instead.

network\_name
    The name of the IRC network that this server will be a member of.
    This is used in the welcome message and ``NETWORK=`` in 005.

hub
    A boolean which defines whether or not this IRC server will be
    serving as a hub, i.e. have multiple servers connected to it.

vhost
    An optional text field which defines an IPv4 address from which
    to connect outward to other IRC servers.

vhost6
    An optional text field which defines an IPv6 address from which
    to connect outward to other IRC servers.

ssl\_cert
    Path to the PEM-encoded TLS certificate (chain). The private key may be
    included in the same file or placed in a separate ``ssl_private_key``
    file. TLS is enabled when this is set and ``sslport`` lines are present
    in ``listen {}`` blocks.

ssl\_private\_key
    Path to the PEM-encoded private key, if stored separately from the
    certificate. Optional; omit if the key is included in ``ssl_cert``.

ssl\_dh\_params
    Path to a file containing Diffie-Hellman parameters for DHE cipher
    suites. Optional but recommended; without it, clients may fall back to
    weak built-in DH groups.  Generate instantly with::

        ophion-mkdhparam -bits 2048 -out etc/dh.pem

ssl\_cipher\_list
    Restrict which TLS cipher suites are accepted. The default built-in list
    already prefers AEAD and forward-secrecy ciphers. Only set this for
    specific compliance requirements.

ssl\_client\_cert
    A boolean (yes/no). When enabled, the server requests a TLS client
    certificate from connecting users. Enables certificate fingerprint
    authentication for operators (see ``m_certfp``). May cause issues with
    some Chromium-based WebSocket clients. Default: no.

ssld\_count
    The number of ssld helper processes to start. Each ssld uses two file
    descriptors per TLS connection. For busy servers, set to
    (number of CPU cores - 1). Default: 1.

admin {} block
--------------

::

   admin {
       name = "text";
	   description = "text";
	   email = "text";
   };

This block provides the information which is returned by the ``ADMIN``
command.

name
    The name of the administrator running this service.

description
    The description of the administrator's position in the network.

email
    A point of contact for the administrator, usually an e-mail address.

class {} block
--------------

::

    class "name" {
            ping_time = duration;
            number_per_ip = number;
            number_per_ip_global = number;
            cidr_ipv4_bitlen = number;
            cidr_ipv6_bitlen = number;
            number_per_cidr = number;
            max_number = number;
            sendq = size;
    };
    
    class "name" {
            ping_time = duration;
            connectfreq = duration;
            max_number = number;
            sendq = size;
    };    
   
Class blocks define classes of connections for later use. The class name
is used to connect them to other blocks in the config file (auth{} and
connect{}). They must be defined before they are used.

Classes are used both for client and server connections, but most
variables are different.

**class {} variables: client classes**

ping\_time
    The amount of time between checking pings for clients, e.g.: 2
    minutes

number\_per\_ip
    The amount of clients which may be connected from a single IP
    address.

number\_per\_ip\_global
    The amount of clients which may be connected globally from a single
    IP address.

cidr\_ipv4\_bitlen
    The netblock length to use with CIDR-based client limiting for IPv4
    users in this class (between 0 and 32).

cidr\_ipv6\_bitlen
    The netblock length to use with CIDR-based client limiting for IPv6
    users in this class (between 0 and 128).

number\_per\_cidr
    The amount of clients which may be connected from a single netblock.

    If this needs to differ between IPv4 and IPv6, make different
    classes for IPv4 and IPv6 users.

max\_number
    The maximum amount of clients which may use this class at any given
    time.

sendq
    The maximum size of the queue of data to be sent to a client before
    it is dropped.

**class {} variables: server classes**

ping\_time
    The amount of time between checking pings for servers, e.g.: 2
    minutes

connectfreq
    The amount of time between autoconnects. This must at least be one
    minute, as autoconnects are evaluated with that granularity.

max\_number
    The amount of servers to autoconnect to in this class. More
    precisely, no autoconnects are done if the number of servers in this
    class is greater than or equal max\_number

sendq
    The maximum size of the queue of data to be sent to a server before
    it is dropped.

auth {} block
-------------

::

    auth {
    	user = "hostmask";
    	password = "text";
    	spoof = "text";
    	flags = list;
    	class = "text";
    };

auth {} blocks allow client connections to the server, and set various
properties concerning those connections.

Auth blocks are evaluated from top to bottom in priority, so put special
blocks first.

auth {} variables
~~~~~~~~~~~~~~~~~

user
    A hostmask (``user@host``) that the auth {} block applies to. It is
    matched against the hostname and IP address (using :: shortening for
    IPv6 and prepending a 0 if it starts with a colon) and can also use
    CIDR masks. You can have multiple user entries.

password
    An optional password to use for authenticating into this auth{}
    block. If the password is wrong the user will not be able to connect
    (will not fall back on another auth{} block).

spoof
    An optional fake hostname (or ``user@host``) to apply to users
    authenticated to this auth{} block. In ``STATS i`` and ``TESTLINE``, an
    equals sign (=) appears before the ``user@host`` and the spoof is shown.

flags
    A list of flags to apply to this ``auth{}`` block. They are listed
    below. Some of the flags appear as a special character,
    parenthesized in the list, before the ``user@host`` in ``STATS i`` and
    ``TESTLINE``.

class
    A name of a class to put users matching this auth{} block into.

auth {} flags
~~~~~~~~~~~~~

encrypted
    The password used has been encrypted.

spoof\_notice
    Causes the IRCd to send out a server notice when activating a spoof
    provided by this auth{} block.

dnsbl\_exempt ($)
    Users in this auth{} block are exempted from DNS blacklist checks.
    However, they will still be warned if they are listed.

kline\_exempt (^)
    Users in this auth{} block are exempted from DNS blacklists, k:lines
    and x:lines.

spambot\_exempt
    Users in this auth{} block are exempted from spambot checks.

shide\_exempt
    Users in this auth{} block are exempted from some serverhiding
    effects.

jupe\_exempt
    Users in this auth{} block do not trigger an alarm when joining
    juped channels.

resv\_exempt
    Users in this auth{} block may use reserved nicknames and channels.

    .. note:: The initial nickname may still not be reserved.
          
flood\_exempt (\|) Users in this auth{} block may send arbitrary
    amounts of commands per time unit to the server. This does not
    exempt them from any other flood limits. You should use this
    setting with caution.

need\_ssl
    Users in this auth{} block must be connected via SSL/TLS, otherwise
    they will be rejected.

need\_sasl
    Users in this auth{} block must identify via SASL, otherwise they
    will be rejected.

exempt {} block
---------------

::

    exempt {
    	ip = "ip";
    };

An exempt block specifies IP addresses which are exempt from ``D:lines`` and
throttling. Multiple addresses can be specified in one block. Clients
coming from these addresses can still be ``K/G/X:lined`` or banned by a DNS
blacklist unless they also have appropriate flags in their auth{} block.

**exempt {} variables**

ip
    The IP address or CIDR range to exempt.

privset {} block
----------------

::
   
    privset {
    	extends = "name";
    	privs = list;
    };

A privset (privilege set) block specifies a set of operator privileges.

**privset {} variables**

extends
    An optional privset to inherit. The new privset will have all
    privileges that the given privset has.

privs
    Privileges to grant to this privset. These are described in the
    operator privileges section.

operator {} block
-----------------

Operator authentication has moved to SASL.  Clients authenticate *before*
registration completes and receive oper status automatically at the 001
Welcome.  The ``OPER`` command is a stub that prints a redirect notice.

Authentication methods:

* **SASL PLAIN** (password) — standard IRC client SASL support::

      CAP REQ :sasl
      AUTHENTICATE PLAIN
      AUTHENTICATE <base64(\0<blockname>\0<password>)>

* **IRCX AUTH shorthand** (single command, no CAP needed)::

      AUTH PLAIN I :<base64(\0<blockname>\0<password>)>

* **SASL EXTERNAL** (certificate fingerprint; certfp\_only blocks only)::

      AUTHENTICATE EXTERNAL
      AUTHENTICATE =          (= or empty triggers auto-discover)

  IRCX shorthand::

      AUTH EXTERNAL I

Block syntax::

   operator "name" {
        user = "hostmask";
        password = "text";
        fingerprint = "method:hexdigest";
        umodes = list;
        snomask = "text";
        flags = list;
        privset = "name";
   };

**operator {} variables**

user
    A user@host mask the client must match.  CIDR is supported.
    auth{} spoofs work; other kinds of spoofs do not.  Multiple
    ``user =`` lines are accepted; the client must match at least one.

    When ``certfp_only`` is in flags and no ``user =`` lines are set,
    a synthetic ``*@*`` entry is added automatically — any host matches.

password
    Password verified by SASL PLAIN.  Encrypted (crypt(3)) by default;
    use ``~encrypted`` to store plaintext.  Generate a hash with::

        mkpasswd -m sha512 yourpassword

    May be omitted when ``certfp_only`` is set.

fingerprint
    TLS client certificate fingerprint.  Format: ``method:hexdigest``
    where method is one of ``cert_sha256``, ``cert_sha512``,
    ``spki_sha256``, ``spki_sha512``.

    Without ``certfp_only``: SASL PLAIN checks certfp AND password.
    With ``certfp_only``: certfp alone grants oper status.

    Compute the fingerprint::

        ophion-mkfingerprint spki_sha512 client.crt

umodes
    A list of usermodes to apply on successful oper-up.

snomask
    A server notice mask to apply on successful oper-up.

privset
    The privilege set granted on oper-up.  Must be defined before this
    operator{} block.

flags
    Options for this operator block.  Listed below.

**operator {} flags**

encrypted
    Password is crypt(3)-hashed.  Enabled by default; use
    ``~encrypted`` to store passwords in plaintext.

need\_ssl
    Require a TLS connection to authenticate.

certfp\_only
    Certificate fingerprint alone is sufficient; no password is needed
    or checked.  Requires ``fingerprint =`` to be set.  Without any
    ``user =`` lines, any host is accepted.

connect {} block
----------------

::
       
    connect "name" {
    	host = "text";
    	send_password = "text";
    	accept_password = "text";
    	port = number;
    	hub_mask = "mask";
    	leaf_mask = "mask";
    	class = "text";
    	flags = list;
    	aftype = protocol;
    };

Connect blocks define what servers may connect or be connected to.

**connect {} variables**

host
    The hostname or IP to connect to.

    .. note:: Furthermore, if a hostname is used, it must have an
              ``A`` or ``AAAA`` record (no ``CNAME``) and it must be
              the primary hostname for inbound connections to work.

send\_password
    The password to send to the other server.

accept\_password
    The password that should be accepted from the other server.

port
    The port on the other server to connect to.

hub\_mask
    An optional domain mask of servers allowed to be introduced by this
    link. Usually, "\*" is fine. Multiple hub\_masks may be specified,
    and any of them may be introduced. Violation of hub\_mask and
    leaf\_mask restrictions will cause the local link to be closed.

leaf\_mask
    An optional domain mask of servers not allowed to be introduced by
    this link. Multiple leaf\_masks may be specified, and none of them
    may be introduced. leaf\_mask has priority over hub\_mask.

class
    The name of the class this server should be placed into.

flags
    A list of flags concerning the connect block. They are listed below.

aftype
    The protocol that should be used to connect with, either ipv4 or
    ipv6. This defaults to neither, allowing connection using either
    address family.

**connect {} flags**

encrypted
    The value for accept\_password has been encrypted.

autoconn
    The server should automatically try to connect to the server defined
    in this connect {} block if it's not connected already and
    max\_number in the class is not reached yet.

compressed
    Enable zstd stream compression for this server connection (requires
    Ophion to be built with libzstd).  When set and both ends advertise
    the ``ZSTD`` server capability, the initiating server sends
    ``STARTCOMPRESS`` after the handshake and compresses all subsequent
    traffic.  Compression reduces bandwidth and speeds up netbursts.

    Only meaningful on the initiating (connecting) side.  The accepting
    side activates compression automatically when it receives
    ``STARTCOMPRESS``.

    .. note:: If you have trouble establishing a link, disable this flag
              first — compression can mask error messages during setup.

    .. note:: zstd compression and MessagePack framing (``MSGPACK``
              capability) are mutually exclusive.  When ``compressed;``
              is active, MessagePack framing is not activated.  To use
              MessagePack framing, omit the ``compressed;`` flag.

topicburst
    Topics should be bursted to this server.

    This is enabled by default.

listen {} block
---------------

::

   listen {
        host = "text";
        port = number;
        sslport = number;
        wsock = boolean;
        defer_accept = boolean;
        ssl_cert = "path";
        ssl_key = "path";
        sni_name = "text";
        motd_file = "path";
        proxy = boolean;
   };

A listen block specifies what ports a server should listen on.  Multiple
``listen {}`` blocks may be defined; each is processed independently.
Within a single block, ``host``, ``ssl_cert``, ``ssl_key``,
``sni_name``, and ``motd_file`` are "sticky" state: they apply to every
``port`` and ``sslport`` line that follows them in the same block.

Basic TLS (using the global ``serverinfo {}`` certificate) requires only
``ssl_cert`` in ``serverinfo {}`` and one or more ``sslport`` lines.  For
per-listener certificates driven by TLS SNI — serving different hostnames
with different certificates on the same IP — set ``ssl_cert``,
``ssl_key``, and ``sni_name`` inside the listener block as well.

**listen {} variables**

host
    An optional IP address or hostname to bind the following ``port`` and
    ``sslport`` listeners to.  If omitted, the ircd listens on all
    available interfaces (both IPv4 ``0.0.0.0`` and IPv6 ``::``).

    Applies to every ``port`` and ``sslport`` line that appears after it
    in the same ``listen {}`` block, up to the next ``host`` line.

    You may specify multiple ``host`` / ``port`` pairs inside one block::

        listen {
            host = "192.0.2.1";
            port = 6667;
            sslport = 6697;

            host = "2001:db8::1";
            port = 6667;
            sslport = 6697;
        };

port
    A plain-text (unencrypted) IRC port to listen on.  Clients that
    connect here receive no TLS wrapping; they may optionally upgrade to
    TLS with STARTTLS (via the ``m_starttls`` extension module) if it is
    loaded.

    Multiple ports may be listed as a comma-separated list.  A contiguous
    range may be written with ``..``::

        port = 6665 .. 6669, 6697;

    Standard IRC client port: ``6667`` (plaintext).

sslport
    A TLS-wrapped IRC port.  Clients connect directly over TLS; no
    STARTTLS negotiation step is required or performed.  The TLS handshake
    happens immediately, before any IRC protocol data is exchanged.

    Requires at minimum ``ssl_cert`` (and optionally ``ssl_private_key``)
    to be configured in the global ``serverinfo {}`` block.  When
    per-listener ``ssl_cert`` / ``ssl_key`` / ``sni_name`` are also set
    (see below), those override the global certificate for connections that
    match the corresponding SNI hostname.

    Standard IRC+TLS client port: ``6697``.

wsock
    A boolean (yes/no).  When ``yes``, the listener accepts WebSocket
    connections instead of raw IRC connections.  WebSocket clients must
    negotiate the ``IRC`` subprotocol (i.e., send
    ``Sec-WebSocket-Protocol: IRC`` in the HTTP upgrade request).

    Both plaintext WebSocket (``ws://``, via ``port``) and TLS WebSocket
    (``wss://``, via ``sslport``) are supported.  A single listener block
    may contain both ``port`` and ``sslport`` lines alongside ``wsock = yes``
    to provide both variants simultaneously.

    WebSocket listeners and standard IRC listeners cannot be mixed in the
    same block — define separate blocks for each.

    Default: ``no``.

defer\_accept
    A boolean (yes/no).  When enabled, the kernel defers completing the
    TCP three-way handshake until the client sends the first byte of data.
    This prevents scanners and port-knocers from consuming accept()
    resources before sending anything.

    Disable this if you run software that expects the server to speak
    first after connection, such as BOPM (open-proxy monitor), because
    the server will not send a banner until data arrives.  BOPM's HTTP
    CONNECT scanner is unaffected; only its raw-connect checks matter.

    When TLS is in use (``sslport``), ``defer_accept`` is automatically
    enabled regardless of this setting because the TLS handshake always
    requires the client to speak first.

    Default: ``yes``.

ssl\_cert
    Path to a PEM-encoded TLS certificate (or certificate chain) to use
    for this specific listener.  When set together with ``sni_name``,
    this certificate is served to TLS clients that send a matching SNI
    hostname in their ``ClientHello`` message.

    This overrides the global ``serverinfo { ssl_cert = ...; }`` for the
    affected listener.  The ``serverinfo`` certificate still serves as
    the fallback for clients that send no SNI or a non-matching SNI.

    The file should contain the server's leaf certificate first, followed
    by any intermediate CA certificates needed to build a complete trust
    chain.  PEM format only; DER is not supported.

    .. note::
        This directive has no effect on plain ``port`` listeners — TLS is
        only active on ``sslport`` listeners.  Setting ``ssl_cert`` without
        also setting ``sni_name`` is valid but has no additional effect
        over the ``serverinfo`` global certificate.

ssl\_key
    Path to the PEM-encoded private key corresponding to ``ssl_cert``.
    May be omitted if the private key is embedded in the same file as the
    certificate (i.e., the ``ssl_cert`` file already contains both the
    certificate and the ``-----BEGIN PRIVATE KEY-----`` / ``-----BEGIN RSA
    PRIVATE KEY-----`` section).

    When omitted, Ophion falls back to ``ssl_cert`` for the key material.

    Keep this file readable only by the user that runs the ircd process::

        chmod 600 /etc/ircd/example.key

sni\_name
    The DNS hostname that activates this certificate.  When a TLS client
    sends a Server Name Indication (SNI) extension whose value matches
    this string exactly, the ssld helper selects the ``ssl_cert``/
    ``ssl_key`` pair from this listener block rather than the global
    ``serverinfo`` certificate.

    SNI matching is **case-insensitive** and **exact** — wildcards are not
    supported in this field.  To serve multiple hostnames (e.g.
    ``irc.example.com`` and ``irc.example.org``) with separate certificates,
    define separate ``listen {}`` blocks that bind to the same port with
    different ``sni_name`` values.

    Clients that send no SNI (older IRC clients, raw ``openssl s_client``
    without ``-servername``) continue to receive the global
    ``serverinfo { ssl_cert }`` certificate.

    ``sni_name`` may be set **without** ``ssl_cert``.  In that case no
    per-listener TLS certificate is registered (the global
    ``serverinfo { ssl_cert }`` is used for all TLS clients), but the
    IRC-level identity still switches: RPL_MYINFO (004), RPL_YOURHOST
    (002), RPL_WHOISSERVER (312), and MOTD headers all show ``sni_name``
    instead of the global server name.  This is useful on plain (non-TLS)
    listeners where you want different branded server names per port.

motd\_file
    Path to a plain-text MOTD file shown to clients connecting through this
    listener **instead of** the global MOTD (``ircd.motd``).  Each line of
    the file becomes one ``RPL_MOTD (372)`` line in the welcome burst.

    Useful when one ircd instance serves several branded entry points
    (hostnames) via ``sni_name`` and each needs its own welcome text.

    The file is read and cached in memory at config load time and again on
    every ``REHASH`` — no restart is required.  Removing ``motd_file`` from
    the config and issuing ``REHASH`` reverts that listener to the global
    MOTD.

    When ``motd_file`` is present the full MOTD is always sent to clients
    on this listener; the ``short_motd`` general setting is ignored for
    them.

    .. note::
        The file path is relative to the ircd working directory (or
        absolute).  Make sure the ircd process can read it.  Missing or
        unreadable ``motd_file`` is treated as an empty MOTD — clients
        will receive ``RPL_MOTDSTART`` and ``RPL_ENDOFMOTD`` with no
        ``RPL_MOTD`` lines in between.

**Per-listener SNI certificate example**

The following demonstrates a complete dual-hostname TLS setup using SNI.
Both hostnames share the same port (6697); the appropriate certificate is
selected based on the SNI value the connecting client provides::

   /* Global fallback certificate — used for clients that send no SNI */
   serverinfo {
       ssl_cert = "etc/fallback.pem";
       ssl_private_key = "etc/fallback.key";
   };

   /* irc.example.com — plain ports on all interfaces */
   listen {
       defer_accept = yes;
       port = 6665 .. 6669;
       sslport = 6697;
   };

   /* irc.example.com — SNI-specific certificate for this hostname */
   listen {
       host = "192.0.2.1";
       sslport = 6697;
       ssl_cert = "etc/example-com.pem";
       ssl_key  = "etc/example-com.key";
       sni_name = "irc.example.com";
   };

   /* irc.example.org — different certificate, same port */
   listen {
       host = "192.0.2.1";
       sslport = 6697;
       ssl_cert = "etc/example-org.pem";
       ssl_key  = "etc/example-org.key";
       sni_name = "irc.example.org";
   };

In this configuration:

* A client connecting and sending ``SNI=irc.example.com`` receives the
  ``example-com.pem`` certificate.
* A client connecting and sending ``SNI=irc.example.org`` receives the
  ``example-org.pem`` certificate.
* A client sending no SNI (or an unknown hostname) receives the global
  ``fallback.pem`` certificate.

**Per-listener server identity with custom MOTD**

``sni_name`` also controls what clients see as the server name in IRC
numerics — ``RPL_MYINFO (004)``, ``RPL_YOURHOST (002)``,
``RPL_WHOISSERVER (312)``, and the MOTD header ``RPL_MOTDSTART (375)``.
Combine it with ``motd_file`` to give each entry point a fully distinct
identity without running separate ircd processes::

   /* Main network entry point — global certificate and MOTD */
   listen {
       port    = 6667;
       sslport = 6697;
   };

   /* Branded secondary hostname — separate certificate, separate MOTD */
   listen {
       host      = "192.0.2.1";
       sslport   = 6697;
       ssl_cert  = "etc/irc2-example-com.pem";
       ssl_key   = "etc/irc2-example-com.key";
       sni_name  = "irc2.example.com";
       motd_file = "etc/irc2.motd";
   };

Clients connecting to ``irc2.example.com`` will see ``irc2.example.com``
in all IRC welcome numerics and receive the custom ``irc2.motd`` MOTD.
Clients connecting to the plain port or without an SNI match see the
global server name and the global MOTD.

``sni_name`` can also be used on plain (non-TLS) ``port`` listeners to
give different ports distinct IRC identities without any TLS involvement::

   listen { port = 6667; };                       /* global identity */
   listen { port = 7000; sni_name = "alt.net"; }; /* alt.net identity */

**How SNI certificate selection works internally**

Ophion delegates all TLS work to the ``ssld`` helper process.  During
startup and on every ``REHASH``, the ircd sends each ssld instance a
configuration message for the global certificate, followed by one message
per ``listen {}`` block that has ``sni_name`` set.  These messages
register named SSL contexts inside ssld.

When a new TLS connection arrives, the wolfSSL SNI callback fires during
the handshake.  It looks up the incoming hostname in the registered context
table.  On a hit, it switches the connection to the matching context
(certificate + key + cipher preferences) before the handshake completes.
On a miss, the default context (global ``serverinfo`` certificate) is used.

Up to 16 per-listener SNI certificates are supported simultaneously.
Attempting to register a 17th will log a warning and fall back to the
global certificate for that listener.

proxy
    A boolean (yes/no).  When ``yes``, every new TCP connection accepted on
    this listener **must** begin with a PROXY protocol version 2 binary
    header sent by the upstream load balancer before any IRC data.  The
    header encodes the original client's IP address and TCP port in a compact
    binary format; Ophion reads and validates it before any IRC protocol
    parsing begins.

    After a successful parse, Ophion replaces the connecting address (the
    load balancer's IP) with the real client IP everywhere that matters:

    * D-line and K-line checks
    * Per-IP throttle and reconnect-rate limiting
    * In-process DNS reverse-lookup and DNSBL checks
    * Ban and exempt matching
    * Host cloaking
    * ``/whois``, operator snotices, and server-to-server metadata
    * ``STATS P`` port listing

    **Security gating:** Only connections whose TCP source IP is listed in
    the global ``proxy_trusted {}`` block (see below) are accepted on a
    ``proxy = yes`` listener.  Any connection from an untrusted source is
    closed silently and logged.  This prevents clients from spoofing their
    IP by sending a fake PROXY header directly to the IRC port.

    .. warning::
        **Always** combine ``proxy = yes`` with a firewall rule that allows
        port 6697 only from your load balancer's IPs.  ``proxy_trusted {}``
        enforces this at the application layer; the firewall enforces it at
        the network layer.  Both layers are required for a secure deployment.

    For TLS (``sslport``) listeners the PROXY v2 header arrives **before**
    the TLS ``ClientHello`` on the raw TCP stream.  Ophion consumes the
    header bytes first, then hands the remainder of the stream to ssld for
    TLS negotiation.  As a result:

    * TLS is terminated by Ophion (end-to-end encryption — the LB never
      sees decrypted IRC traffic).
    * TLS client certificate fingerprints (``certfp``) work correctly.
    * SNI-based certificate selection works correctly.

    Health-check connections from the load balancer send a PROXY ``LOCAL``
    command (command byte ``0x00``) with no address payload.  Ophion accepts
    these without modifying the stored IP; the connection times out during
    IRC registration.  AWS NLB and most other LBs close health-check
    connections after a successful TCP handshake, so the time-out is benign.

    Default: ``no``.

**PROXY protocol v2 setup example**

::

   /* Trust only the LB private subnet */
   proxy_trusted {
       ip = "10.0.1.0/24";
   };

   /* Public TLS port via the load balancer */
   listen {
       host = "0.0.0.0";
       sslport = 6697;
       proxy = yes;
   };

   /* Direct plaintext port for local/monitoring access — no PROXY */
   listen {
       host = "127.0.0.1";
       port = 6667;
   };

**proxy_trusted {} block**

::

   proxy_trusted {
        ip = "cidr";
   };

The ``proxy_trusted {}`` block lists the IP addresses and CIDR ranges of
load balancers that are permitted to present PROXY v2 headers on any
``proxy = yes`` listener.  This block is global — it applies to every
proxy-enabled listener on the server.  It is rebuilt in full on every
``REHASH``; no restart is needed to add or remove entries.

Each ``ip =`` line accepts a single IPv4 or IPv6 address or CIDR prefix.
Any number of entries may be listed::

   proxy_trusted {
       ip = "10.0.1.0/24";         /* VPC subnet containing the LB nodes   */
       ip = "203.0.113.5";         /* a single specific LB IP               */
       ip = "2001:db8:1::/48";     /* an IPv6 LB prefix                     */
   };

If the block is absent or empty while ``proxy = yes`` is set on a listener,
every connection on that listener is rejected.  This is a safe default —
connections fail visibly rather than silently passing through with the wrong
IP.

**How PROXY v2 parsing works internally**

When a connection arrives on a ``proxy = yes`` listener:

1. ``accept_precallback()`` checks whether the TCP source IP is in the
   trusted proxy list.  If not, the socket is closed immediately.  If yes,
   the normal D-line, throttle, and reject-cache checks are skipped (they
   apply to the load balancer's IP, which is irrelevant).

2. ``add_connection()`` allocates the client structure, stores the LB IP
   as a placeholder, and schedules ``proxy_v2_read_cb()`` via
   ``op_setselect()``.  SSL/wsock proxy setup and connection processing are
   both deferred.

3. ``proxy_v2_read_cb()`` uses ``MSG_PEEK`` in a loop until the full header
   is buffered.  The minimum is 16 bytes (fixed header); the maximum is 52
   bytes (TCP/IPv6 header).  Once available it:

   a. Validates the 12-byte HAProxy magic signature.
   b. Checks the version nibble (must be ``0x2``).
   c. Reads the 2-byte address-section length and waits for it to arrive.
   d. Consumes exactly ``16 + addrlen`` bytes from the socket; remaining
      bytes (e.g. the TLS ``ClientHello``) are untouched.
   e. For command ``PROXY`` (``0x01``): extracts ``src_addr`` / ``src_port``
      from the address section and overwrites ``localClient->ip``,
      ``sockhost``, and ``host``.
   f. Re-runs D-line, reject-cache, and throttle checks against the real IP.
   g. Calls ``complete_connection()`` which sets up SSL/wsock helpers and
      proceeds with connection registration.

4. For command ``LOCAL`` (``0x00``): no address replacement.  The
   connection proceeds with the LB's IP and times out during IRC
   registration.

**Deploying behind a load balancer**

This section covers the two major cloud platforms — AWS and Azure — and
explains exactly which load balancer products work with Ophion's PROXY v2
support, how to configure them, and what the limitations are.

AWS — Network Load Balancer (recommended for IRC TLS)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An AWS Network Load Balancer (NLB) operates at Layer 4 (TCP/UDP).  It
passes TCP streams through unchanged, which means:

* Ophion terminates TLS, not the load balancer.
* TLS client certificate fingerprints (``certfp``) are visible to Ophion.
* SNI-based certificate selection works correctly.
* The NLB natively supports PROXY protocol v2 — enabled per target group
  with a single checkbox, no additional software required.

**Architecture**::

   IRC clients
      │
      ▼  TCP 6697 (TLS pass-through)
   AWS NLB  ──── Proxy Protocol v2 header prepended ────►
      │
      ▼  TCP 6697
   EC2 instance / ECS task running Ophion
      │
      ▼  ssld reads TLS, Ophion reads IRC

**Step-by-step AWS NLB setup**

1. Create the NLB:

   * Type: ``Network`` (not Application).
   * Scheme: ``Internet-facing`` (for public IRC access).
   * Listener: ``TCP``, port ``6697``.
   * Availability Zones: select your subnets.

2. Create a Target Group:

   * Target type: ``Instances`` or ``IP``.
   * Protocol: ``TCP``.
   * Port: ``6697``.
   * Health check: ``TCP`` (the NLB opens a TCP connection; Ophion sends
     the IRC banner after receiving the PROXY LOCAL header or lets it time
     out — either way the TCP handshake succeeds and the health check passes).
   * **Enable Proxy Protocol v2**: under *Attributes*, toggle
     ``Proxy protocol v2 → Enabled``.

3. Register your EC2 instance(s) / IP addresses as targets.

4. Attach the target group to the NLB listener.

5. Security Groups / NACLs:

   * Allow inbound TCP 6697 from ``0.0.0.0/0`` (or your client ranges) on
     the **NLB** — NLBs do not have security groups; use NACLs or rely on
     the instance security group.
   * Allow inbound TCP 6697 **only from the NLB's private subnet CIDRs** on
     the **instance security group**.  This ensures clients cannot bypass the
     NLB and connect directly.

6. Find the NLB's private source IPs:

   In the EC2 console go to *Network Interfaces* and filter by the NLB's
   name.  Each availability zone has its own private IP.  Note all of them.
   Alternatively, trust the entire LB subnet CIDR, which is stable even
   as node IPs change during NLB scaling events.

**Ophion configuration for AWS NLB**::

   /* Replace with your NLB's private subnet(s) from step 6 above.
    * Using the whole subnet is safer than individual IPs because NLBs
    * can change their private IPs when they scale across AZs. */
   proxy_trusted {
       ip = "10.0.1.0/24";   /* NLB private subnet, AZ-a */
       ip = "10.0.2.0/24";   /* NLB private subnet, AZ-b */
   };

   listen {
       host = "0.0.0.0";     /* bind all IPv4 interfaces */
       sslport = 6697;
       proxy = yes;
   };

   /* Optional: also accept IPv6 if your VPC has IPv6 */
   listen {
       host = "::";
       sslport = 6697;
       proxy = yes;
   };

   /* Internal plaintext port — reachable only from localhost, no PROXY */
   listen {
       host = "127.0.0.1";
       port = 6667;
   };

**What works through AWS NLB**

+-------------------------------+--------+
| Feature                       | Works? |
+===============================+========+
| Real client IP                | Yes    |
+-------------------------------+--------+
| D-lines / K-lines             | Yes    |
+-------------------------------+--------+
| Per-IP throttle               | Yes    |
+-------------------------------+--------+
| DNSBL / in-process checks     | Yes    |
+-------------------------------+--------+
| TLS client cert fingerprint   | Yes    |
+-------------------------------+--------+
| SNI certificate selection     | Yes    |
+-------------------------------+--------+
| End-to-end TLS encryption     | Yes    |
+-------------------------------+--------+
| WebSocket (wss://)            | Yes    |
+-------------------------------+--------+
| IPv6 clients                  | Yes    |
+-------------------------------+--------+

AWS — Application Load Balancer (WebSocket only)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An AWS Application Load Balancer (ALB) operates at Layer 7 (HTTP/HTTPS).
It **terminates TLS** and speaks HTTP to the backend.  This makes it
**unsuitable for raw IRC connections** (TLS pass-through is not possible)
but it works for WebSocket (``wss://``) clients connecting through a web
IRC client like The Lounge or KiwiIRC.

**Limitations when using an ALB:**

* The ALB terminates TLS — Ophion never sees the client's TLS session.
  ``certfp`` (client certificate fingerprints) **does not work**.
* The ALB does **not** send PROXY protocol v2 headers to backends (this
  is an NLB feature only).  Client IP information is transmitted via the
  HTTP ``X-Forwarded-For`` header inside the HTTP upgrade request.
  Ophion's PROXY v2 implementation does not read ``X-Forwarded-For``;
  the client IP will appear as the ALB's private IP.

**Use the ALB for wss:// only if you accept the above limitations.**  The
real client IP will not be available to Ophion, meaning IP-based bans and
throttle will apply to the ALB's IP rather than the client.

If you need correct client IPs for WebSocket clients, use an NLB with TCP
pass-through instead (``wsock = yes; sslport = 8443; proxy = yes;``).

**ALB configuration for WebSocket**

1. Create an ALB with an HTTPS listener on port ``443`` or ``8443``.
2. Create a Target Group: ``HTTP``, port ``8080`` (or whichever plain
   wsock port Ophion listens on internally).
3. Health check: HTTP GET on ``/`` — the wsock listener will return
   a non-WS response; the ALB health check will likely get a 400 but
   mark the target healthy after the TCP handshake succeeds.  Configure
   the health check to accept HTTP 400 as healthy.
4. Install your TLS certificate on the ALB (ACM certificate works).

**Ophion configuration for ALB WebSocket**::

   /* No proxy = yes here — the ALB does not send PROXY v2 headers.
    * Client IPs will appear as the ALB's private IP in Ophion. */
   listen {
       host = "0.0.0.0";
       port = 8080;    /* plain wsock port for ALB backend */
       wsock = yes;
   };

Azure — native load balancer options
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Azure has several load balancing products.  Their PROXY protocol support
differs significantly from AWS.

**Azure Load Balancer (Standard SKU)**

Azure's native Layer 4 load balancer is a pure NAT device.  It does
**not** support PROXY protocol in any version.  When Ophion receives a
connection through an Azure Load Balancer the source IP will always be the
Azure LB's private IP — you cannot recover the real client IP this way.

This product is **not suitable** as a front-end for Ophion if correct
client IP handling is required.

**Azure Application Gateway**

Azure Application Gateway is a Layer 7 HTTP/HTTPS reverse proxy.  Starting
in 2021 it can insert a PROXY protocol v2 header toward backends when the
backend setting "Connection Draining → Enable Proxy Protocol" is turned on.
However, like the AWS ALB, the Application Gateway **terminates TLS**.
This means:

* ``certfp`` does not work.
* SNI-based cert selection is handled by the Application Gateway, not Ophion.
* It only speaks HTTP/HTTPS to backends — suitable for ``wsock`` connections
  but not for raw IRC TLS.

If you use Application Gateway in front of a WebSocket (``wsock = yes``)
Ophion listener with ``proxy = yes``, the real client IP **will** be
delivered correctly (the App GW sends PROXY v2 with the client IP).  Bans
and throttle will apply to the real IP.  TLS certfp will not work.

**Azure Front Door / Azure CDN**

These products are Layer 7 only and terminate TLS.  They are not suitable
for raw IRC.  They do not support PROXY protocol v2 to backends.

**Recommended Azure architecture: HAProxy intermediary**

The cleanest approach on Azure is to run HAProxy VMs in front of Ophion.
HAProxy is a mature load balancer that fully supports PROXY protocol v2.
Azure Load Balancer (Standard) distributes TCP across HAProxy VMs, and
each HAProxy instance adds the PROXY v2 header before forwarding to Ophion.

::

   IRC clients
      │
      ▼  TCP 6697 (TLS pass-through)
   Azure Load Balancer (Standard)
      │  (no PROXY header — Azure LB is pure NAT)
      ▼  TCP 6697
   HAProxy VMs (2 or more for HA)
      │  (adds PROXY v2 header with real client IP)
      ▼  TCP 6697
   Azure VM running Ophion

**HAProxy configuration** (``/etc/haproxy/haproxy.cfg``)::

   global
       log /dev/log local0
       maxconn 50000

   defaults
       mode    tcp
       log     global
       option  dontlognull
       timeout connect 5s
       timeout client  5m
       timeout server  5m

   frontend irc_tls
       bind *:6697
       default_backend ophion_tls

   backend ophion_tls
       option  tcp-check
       server  ophion1 10.0.3.4:6697 check send-proxy-v2
       # If you have multiple Ophion instances:
       # server  ophion2 10.0.3.5:6697 check send-proxy-v2

The ``send-proxy-v2`` directive instructs HAProxy to prepend a PROXY v2
binary header to each proxied connection.  HAProxy fills in the original
client's IP and port from its ``accept()`` call.

**Ophion configuration for Azure + HAProxy**::

   /* Trust only the HAProxy VMs.  Use the exact IPs or their subnet. */
   proxy_trusted {
       ip = "10.0.2.4";   /* haproxy-vm-1 private IP */
       ip = "10.0.2.5";   /* haproxy-vm-2 private IP */
   };

   listen {
       host = "0.0.0.0";
       sslport = 6697;
       proxy = yes;
   };

**Azure firewall rules**

On the Ophion VM's Network Security Group:

* Allow TCP 6697 inbound **from the HAProxy subnet only** (e.g. ``10.0.2.0/24``).
* Deny TCP 6697 from all other sources.
* Allow TCP 6667 inbound from ``127.0.0.0/8`` only (or remove entirely).

This prevents clients from bypassing HAProxy and connecting directly to
Ophion, which would let them present an arbitrary PROXY header.

**What works through Azure + HAProxy**

+-------------------------------+--------+
| Feature                       | Works? |
+===============================+========+
| Real client IP                | Yes    |
+-------------------------------+--------+
| D-lines / K-lines             | Yes    |
+-------------------------------+--------+
| Per-IP throttle               | Yes    |
+-------------------------------+--------+
| DNSBL / in-process checks     | Yes    |
+-------------------------------+--------+
| TLS client cert fingerprint   | Yes    |
+-------------------------------+--------+
| SNI certificate selection     | Yes    |
+-------------------------------+--------+
| End-to-end TLS encryption     | Yes    |
+-------------------------------+--------+
| WebSocket (wss://)            | Yes    |
+-------------------------------+--------+
| IPv6 clients                  | Yes *  |
+-------------------------------+--------+

\* Requires HAProxy to bind a dual-stack or IPv6 frontend and Azure Load
Balancer to have IPv6 enabled.  The PROXY v2 header carries the original
IPv6 source regardless of the transport between HAProxy and Ophion.

**Load balancer comparison**

+-----------------------------+-------------------+-----------+-----------+
| Product                     | PROXY v2 support  | IRC TLS   | WebSocket |
+=============================+===================+===========+===========+
| AWS NLB (TCP)               | Native            | Yes       | Yes       |
+-----------------------------+-------------------+-----------+-----------+
| AWS ALB (HTTP/S)            | No                | No        | No IP *   |
+-----------------------------+-------------------+-----------+-----------+
| Azure Load Balancer Std     | No                | No        | No        |
+-----------------------------+-------------------+-----------+-----------+
| Azure Application Gateway   | Yes (HTTP only)   | No        | IP only * |
+-----------------------------+-------------------+-----------+-----------+
| Azure Front Door            | No                | No        | No        |
+-----------------------------+-------------------+-----------+-----------+
| HAProxy (self-managed)      | Native            | Yes       | Yes       |
+-----------------------------+-------------------+-----------+-----------+
| nginx (stream mode)         | Native            | Yes       | Yes       |
+-----------------------------+-------------------+-----------+-----------+

\* Client IP is visible to Ophion through PROXY v2, but TLS is terminated
by the load balancer so ``certfp`` does not work.

**Security checklist**

Before going live with any load-balancer deployment:

* ``proxy_trusted {}`` lists **only** your load balancer's source IPs or
  subnets — not ``0.0.0.0/0`` or any address reachable by the public.
* A firewall rule blocks direct connections to the IRC port from the public
  Internet; only the LB is allowed to reach it.
* The LB health check uses TCP (not HTTP) so it succeeds without sending a
  PROXY header (NLB) or sends a PROXY LOCAL header (HAProxy).
* You have verified ``/whois`` and snotices show the real client IP, not the
  LB IP, after a test connection through the LB.
* You have verified that a D-lined client IP is rejected even when connecting
  through the LB.
* You have verified that ``/stats p`` shows the listener with the ``proxy``
  flag set.

modules {} block
----------------

::
   
    modules {
    	path = "text";
    	module = text;
    };

The modules block specifies information for loadable modules.

**modules {} variables**

path
    Specifies a path to search for loadable modules.

module
    Specifies a module to load, similar to loadmodule.

general {} block
----------------

::

    modules {
    	values
    };

The general block specifies a variety of options, many of which were in
``config.h`` in older daemons. The full set of options with defaults is
documented in ``reference.conf``. The sections below highlight options
most commonly customised on Ophion networks.

**Flood control options**

These options limit the rate at which clients may perform certain
operations. A value of ``0`` disables the limit entirely (the default
for all three).

kick\_flood\_count / kick\_flood\_time
    Controls how many ``KICK`` commands a client may issue within
    *kick\_flood\_time* seconds before being throttled.  Example::

        kick_flood_count = 4;
        kick_flood_time  = 10;

    (Allow at most 4 kicks per 10 seconds.  Default: ``0``/``10``,
    i.e. unlimited.)

mode\_flood\_count / mode\_flood\_time
    Controls how many ``MODE`` changes a client may apply within
    *mode\_flood\_time* seconds.  Example::

        mode_flood_count = 8;
        mode_flood_time  = 10;

    (Default: ``0``/``10``.)

prop\_flood\_count / prop\_flood\_time
    Controls how many ``PROP`` (property set/get) operations a client
    may perform per *prop\_flood\_time* seconds.  Example::

        prop_flood_count = 6;
        prop_flood_time  = 10;

    (Default: ``0``/``10``.)

max\_mode\_params
    Maximum number of mode parameters Ophion will accept in a single
    ``MODE`` command from a client.  Default: ``4``.

mode\_broadcast\_params
    Maximum number of mode parameters included when broadcasting a
    ``MODE`` change to other servers.  ``0`` (default) means no limit
    beyond protocol constraints.

**Server-link backpressure options**

server\_max\_sendq
    Hard limit on the outbound send-queue size for server-to-server links,
    in bytes.  If a server's send queue grows beyond this value the link is
    treated as stuck and dropped immediately, preventing runaway memory
    growth during slow or unresponsive peer connections.

    Set to ``0`` to disable (not recommended for production).  Default:
    ``10485760`` (10 MiB).

    The per-tick fairness cap (``SEND_MAX_FLUSH_BYTES_PER_TICK``, compiled
    to 128 KiB) limits how many bytes are written per event-loop iteration
    regardless of queue depth, ensuring that a bursty server link cannot
    starve client connections.

server\_sendq\_warn\_percent
    Percentage of ``server_max_sendq`` at which a warning is written to the
    server log (``L_SERVER``) each time the flush loop runs above this
    level.  Useful for capacity planning before the hard cap is reached.

    Set to ``0`` to disable.  Default: ``75``.

**connection authentication options**

disable\_auth
    Boolean (yes/no).  When ``yes``, in-process rDNS and DNSBL checks are
    skipped for every incoming connection.  The client is accepted
    immediately without any reverse-DNS lookup or DNSBL check.  This also
    applies to **PROXY protocol v2 listeners**, where skipping the checks
    avoids unnecessary lookups against the spoofed client IP from the
    PROXY header.

    .. warning::
       Do **not** enable on a public-facing server.  It disables all
       in-process IP-based checks (rDNS, DNSBL).

    Recommended only for:

    * Test environments (e.g. ``build_test/etc/ircd.conf``).
    * Closed deployments where all inbound IPs are already trusted (VPN
      gateway, internal corporate IRC server).

    Default: ``yes``.

rdns\_lookups
    Boolean (yes/no).  Whether to perform reverse DNS lookups on
    connecting clients in-process.  Disabling this speeds up connections
    in environments where DNS is slow or unavailable.  Has no effect when
    ``disable_auth = yes``.

    Default: ``no``.

secure\_dns
    Boolean (yes/no).  Encrypt all DNS queries (forward lookups, rDNS,
    and DNSBL queries) using DNS over TLS (DoT, RFC 7858) instead of
    plain UDP.  Requires Ophion compiled with wolfSSL support (standard
    in all packages).

    When enabled, set ``dns_server`` to the IP address of your preferred
    DoT resolver.

    Default: ``no``.

dns\_server
    Quoted string.  IP address of the DNS over TLS resolver to use when
    ``secure_dns = yes``.  Must be a dotted-decimal IPv4 or bracketed
    IPv6 address — hostnames are not accepted here.

    Well-known public resolvers: ``"1.1.1.1"`` (Cloudflare),
    ``"9.9.9.9"`` (Quad9), ``"8.8.8.8"`` (Google).

    Default: ``"1.1.1.1"``.

dns\_port
    Integer.  TCP port for the DoT connection.  The RFC 7858 standard
    port is 853; only change this if your resolver listens elsewhere.

    Default: ``853``.

**IRC operator protection options**

Two Ophion-specific options in the ``general {}`` block control oper
protection:

oper\_kick\_protection
    A boolean (yes/no, default: no). When enabled, O-lined users (IRC
    operators and server admins) receive full channel protection:

    - They **cannot be kicked** from any channel by non-operator sources,
      including ChanServ's AKICK and RESTRICTED enforcement.  Ophion
      enforces this at the protocol level in ``m_kick.c`` so the kick is
      silently dropped before it takes effect.

    - Non-operators **cannot remove +q or +o** from an IRC operator or
      server admin via MODE commands, regardless of their own channel
      status.

    - IRC operators and admins **can always send** to any channel,
      overriding ``+m`` (moderated) and ``+n`` (no external messages)
      restrictions.

    These protections are enforced inside ``modules/m_ircx_oper_godmode.c``
    (hooks ``can_kick`` and ``can_send``) and ``ircd/chmode.c``
    (``chm_op``, ``chm_voice``, ``chm_admin`` MODE_DEL).

    Because protection is enforced at the IRCd protocol level, Atheme
    services automatically respect it — ChanServ KICK and MODE commands
    against opers are rejected by Ophion before they take effect.  No
    special Atheme configuration is required.

oper\_auto\_op
    A boolean (yes/no, default: no). When enabled, O-lined users
    joining a channel are automatically promoted on join.  The mode
    they receive and their access ceiling are controlled by per-oper
    privileges in their ``privset {}`` block:

    ``mode:auto_op`` (without ``mode:auto_admin``)
        The oper joins with ``+o`` (channel-operator).  Their access
        ceiling is ``CHFL_CHANOP`` — they can only modify ``+o`` and
        below (voice, regular users) and cannot grant or remove ``+q``,
        nor perform owner-level channel operations.  This ceiling also
        applies in god mode (``+G``).

    ``mode:auto_admin``
        The oper joins with ``+q`` (channel-owner, prefix ``.``).
        Full ``CHFL_OWNER`` access; no ceiling.  This privilege
        overrides ``mode:auto_op`` if both are present.

    Neither privilege set (or global ``oper_auto_op = yes`` without
    per-oper override)
        The oper joins with ``+q``; full access (the default).

    IRC server admins (``IsAdmin`` / O-lined with ``admin`` flag) are
    always promoted to ``+q`` and are **never** subject to the
    ``mode:auto_op`` ceiling, regardless of privilege configuration.
    In god mode, server admins can always override everything.

    Users with god mode (``+G``) also receive ``+q`` on channel join
    regardless of this flag (subject to the per-oper ceiling above).

    Both flags work independently; you may enable either, both, or
    neither.

See ``doc/oper-guide/oprivs.rst`` for the full list of per-oper channel
level privileges (``mode:auto_op``, ``mode:auto_admin``, ``mode:god``,
etc.) and example ``privset {}`` configurations.

channel {} block
----------------

::

    modules {
    	values
    };

The channel block specifies a variety of channel-related options, many
of which were in ``config.h`` in older daemons. The options are
documented in ``reference.conf``.

serverhide {} block
-------------------

::

    modules {
    	values
    };

The serverhide block specifies options related to server hiding. The
options are documented in ``reference.conf``.

dnsbl {} block
--------------

.. note::

   ``blacklist {}`` is a deprecated alias for ``dnsbl {}``.  It accepts
   the same directives but logs a warning on config load.  Convert all
   ``blacklist {}`` blocks to ``dnsbl {}`` blocks.

::

    dnsbl {
        host = "rbl.efnetrbl.org";
        type = ipv4;
        reject_reason = "${nick}, your IP (${ip}) is listed in ${dnsbl-host}.";
        action = reject;
        log = yes;
        enabled = yes;
    };

Each ``dnsbl {}`` block configures one DNS-based blocklist zone.  All
configured zones are queried in parallel for every incoming client.
The first positive match from any zone triggers the configured action.

Use IRC-specific lists only — e-mail spam lists (SPEWS, SORBS, etc.)
have poor overlap with IRC users and will cause excessive false positives.

**How it works**

The connecting client's IP is reversed and prepended to the zone hostname
to form a DNS A-record query::

    IPv4:  d.c.b.a.zone.example.com
    IPv6:  nibble-reversed-expanded.zone.example.com

If the query returns any A record (NXDOMAIN = clean) the result is compared
against the ``matches`` list (when configured).

**dnsbl {} variables**

host (required)
    The DNSBL zone hostname.  Example: ``"rbl.efnetrbl.org"``.

type (optional)
    Address families to query: ``ipv4``, ``ipv6``, or both
    (``ipv4, ipv6``).  Default: ``ipv4``.

matches (optional)
    A quoted list of A-record return values that count as hits.  When
    omitted, any DNS answer counts as a match.

    Two formats:

    - Last-octet: ``"4"`` ``"127"`` — matches if the last byte equals this
    - Full IPv4: ``"127.0.0.10"`` — matches only that exact return address

    Most zones return ``127.0.0.x`` with different ``x`` per abuse
    category.  Use ``matches`` to accept only relevant categories.

reject\_reason (required)
    Message sent to blocked clients (numeric 465 / ERROR).  Supports
    template variables:

    - ``${ip}`` — connecting IP address
    - ``${host}`` — resolved hostname (or IP if rDNS is disabled)
    - ``${dnsbl-host}`` — DNSBL zone that produced the match
    - ``${nick}`` — client's nick
    - ``${network-name}`` — ``serverinfo::network_name``

action (optional)
    What to do on a positive match.  Default: ``reject``.

    ``reject``
        Disconnect the client immediately with ``reject_reason``.

    ``warn``
        Allow the client through but send an SNO\_REJ (+j) oper notice.
        Useful for monitoring a new zone before enforcing it.

    ``kline``
        Block the client and add a temporary K-line for their IP.
        Hold time is controlled by the ``duration`` directive.

duration (optional)
    K-line hold time when ``action = kline``.  Accepts time suffixes
    (``minutes``, ``hours``, ``days``).  Default: ``1 hour``.

log (optional)
    Boolean (yes/no).  Whether to send an SNO\_REJ (+j) oper notice
    when this zone blocks or warns.  Default: ``yes``.

enabled (optional)
    Boolean (yes/no).  Set to ``no`` to disable the zone without
    removing the block from the config file.  Disabled zones are never
    queried.  Default: ``yes``.

**Exemptions**

DNSBL checks are skipped for clients whose ``auth {}`` block has:

- ``dnsbl_exempt`` — skip DNSBL only
- ``kline_exempt`` — implies ``dnsbl_exempt``

**Statistics**

``/STATS d`` shows each configured DNSBL zone with its cumulative hit count.

iplist {} block
---------------

::

    iplist {
        url = "https://www.spamhaus.org/drop/drop.txt";
        name = "Spamhaus DROP";
        reject_reason = "${nick}, your IP (${ip}) is on a local blocklist.";
        action = reject;
        refresh = 86400;
        log = yes;
        enabled = yes;
    };

Each ``iplist {}`` block downloads a plain-text CIDR/IP blocklist file
and checks every connecting client against it **before** any DNSBL DNS
queries fire.  Matched IPs skip DNS entirely — the check is an in-memory
bitwise CIDR comparison with no network round-trip.

The download runs asynchronously (non-blocking fork + exec of ``curl``
or ``wget``).  The main event loop is never blocked.  Lists are refreshed
at the configured interval.

**File format**

One CIDR prefix or bare IP per line.  Lines beginning with ``#`` or
``;`` are comments and ignored.  Both IPv4 and IPv6 entries are accepted::

    192.0.2.0/24
    10.20.0.0/20
    2001:db8::/32
    198.51.100.42

**iplist {} variables**

url (required)
    Full HTTP/HTTPS URL of the CIDR list to download.

name (optional)
    Short label shown in oper notices and the ``${list-name}`` template
    variable.  Defaults to the URL when omitted.

reject\_reason (required)
    Message sent to blocked clients.  Same template variables as
    ``dnsbl {}`` plus ``${list-name}`` (the ``name`` directive).

action (optional)
    Same as ``dnsbl {}``: ``reject``, ``warn``, or ``kline``.
    Default: ``reject``.

duration (optional)
    K-line hold time when ``action = kline``.  Default: ``1 hour``.

refresh (optional)
    Re-download interval in seconds.  Set to ``0`` to download once at
    startup and never again.  Default: ``3600`` (one hour).

log (optional)
    Boolean (yes/no).  Default: ``yes``.

enabled (optional)
    Boolean (yes/no).  Default: ``yes``.

alias {} block
--------------

::

    alias "name" {
    	target = "text";
    };

Alias blocks allow the definition of custom commands. These commands
send ``PRIVMSG`` to the given target. A real command takes precedence above
an alias.

**alias {} variables**

target
    The target nick (must be a network service (umode ``+S``)) or
    user@server. In the latter case, the server cannot be this server,
    only opers can use user starting with "opers" reliably and the user
    is interpreted on the target server only so you may need to use
    nick@server instead).

cluster {} block
----------------

::
   
    cluster {
    	name = "text";
    	flags = list;
    };
    
The cluster block specifies servers we propagate things to
automatically. This does not allow them to set bans, you need a separate
shared{} block for that.

Having overlapping cluster{} items will cause the command to be executed
twice on the target servers. This is particularly undesirable for ban
removals.

The letters in parentheses denote the flags in ``/stats`` U.

**cluster {} variables**

name
    The server name to share with, this may contain wildcards and may be
    stacked.

flags
    The list of what to share, all the name lines above this (up to
    another flags entry) will receive these flags. They are listed
    below.

**cluster {} flags**

kline (K)
    Permanent ``K:lines``

tkline (k)
    Temporary ``K:lines``

unkline (U)
    ``K:line`` removals

xline (X)
    Permanent ``X:lines``

txline (x)
    Temporary ``X:lines``

unxline (Y)
    ``X:line`` removals

resv (Q)
    Permanently reserved nicks/channels

tresv (q)
    Temporarily reserved nicks/channels

unresv (R)
    ``RESV`` removals

locops (L)
    ``LOCOPS`` messages (sharing this with \* makes ``LOCOPS`` rather similar to
    ``OPERWALL`` which is not useful)

all
    All of the above

shared {} block
---------------

::
   
    shared {
    	oper = "user@host", "server";
    	flags = list;
    };

The shared block specifies opers allowed to perform certain actions on
our server remotely. These are ordered top down. The first one matching
will determine the oper's access. If access is denied, the command will
be silently ignored.

The letters in parentheses denote the flags in ``/stats U``.

**shared {} variables**

oper
    The user@host the oper must have, and the server they must be on.
    This may contain wildcards.

flags
    The list of what to allow, all the oper lines above this (up to
    another flags entry) will receive these flags. They are listed
    below.

    .. note:: While they have the same names, the flags have subtly
              different meanings from those in the cluster{} block.

**shared {} flags**

kline (K)
    Permanent and temporary ``K:lines``

tkline (k)
    Temporary ``K:lines``

unkline (U)
    ``K:line`` removals

xline (X)
    Permanent and temporary ``X:lines``

txline (x)
    Temporary ``X:lines``

unxline (Y)
    ``X:line`` removals

resv (Q)
    Permanently and temporarily reserved nicks/channels

tresv (q)
    Temporarily reserved nicks/channels

unresv (R)
    ``RESV`` removals

all
    All of the above; this does not include locops, rehash, dline,
    tdline or undline.

locops (L)
    ``LOCOPS`` messages (accepting this from \* makes ``LOCOPS`` rather similar
    to ``OPERWALL`` which is not useful); unlike the other flags, this can
    only be accepted from \*@\* although it can be restricted based on
    source server.

rehash (H)
    ``REHASH`` commands; all options can be used

dline (D)
    Permanent and temporary ``D:lines``

tdline (d)
    Temporary ``D:lines``

undline (E)
    ``D:line`` removals

none
    Allow nothing to be done

service {} block
----------------

::

    service {
    	name = "text";
    };

The service block specifies privileged servers (services). These servers
have extra privileges such as setting login names on users and
introducing clients with umode ``+S`` (unkickable, hide channels, etc). This
does not allow them to set bans, you need a separate shared{} block for
that.

Do not place normal servers here.

Multiple names may be specified but there may be only one service{}
block.

**service {} variables**

name
    The server name to grant special privileges. This may not contain
    wildcards.

services {} block
-----------------

::

    services {
        enabled = yes;
        hub = yes;
        db_path = "/var/lib/ophion/services.db";
        nick_expire_days = 30;
        chan_expire_days = 60;
        enforce_delay_secs = 30;
        maxnicks = 10;
        maxmemos = 20;
        registration_open = yes;
    };

The ``services {}`` block configures Ophion's **built-in** account
services layer (NickServ, ChanServ, memos, etc.).  If you are running
an external services package (e.g. Atheme) listed in a ``service {}``
block you do **not** need this block — leave ``enabled = no`` or omit
the block entirely.

.. note:: ``service {}`` (singular) is the *external* privileged server
          block (see above).  ``services {}`` (plural) is the *built-in*
          services configuration.

**services {} variables**

enabled
    Boolean. Activates the built-in services layer.  Default: ``no``.

hub
    Boolean. Set to ``yes`` on the server that owns the services
    database.  Leaf servers participating in a services cluster set
    this to ``no``.

db\_path
    Path to the SQLite database file.  The directory must be writable
    by the ircd process.  Default: ``/var/lib/ophion/services.db``.

nick\_expire\_days
    Days of inactivity before a registered nick is considered expired.
    Default: ``30``.

chan\_expire\_days
    Days of inactivity before a registered channel is expired.
    Default: ``60``.

enforce\_delay\_secs
    Seconds after connection before services enforces nick ownership
    (ghosting/renaming).  Gives users time to identify.  Default: ``30``.

maxnicks
    Maximum nicks a single account may register.  Default: ``10``.

maxmemos
    Maximum unread memos an account may hold.  Default: ``20``.

registration\_open
    Boolean. Whether new nick/channel registrations are accepted.  Set
    to ``no`` to freeze registrations.  Default: ``yes``.

discord {} block
----------------

::

    discord {
        enabled = yes;
        token = "your-bot-token";
        guild_id = "123456789012345678";
        channel_map = "#general=987654321098765432";
        channel_map = "#ops=111222333444555666";
    };

The ``discord {}`` block enables Ophion's Discord bridge.  When
active, the server connects to Discord as a bot and relays messages
between mapped IRC channels and Discord channels in both directions.

**discord {} variables**

enabled
    Boolean. Activates the Discord bridge.  Default: ``no``.

token
    Your Discord bot token.  Obtain it from the Discord developer
    portal.  **Keep this secret** — treat it like a password.

guild\_id
    The snowflake ID of the Discord server (guild) to connect to.
    Enable Developer Mode in Discord, then right-click the server
    icon and choose *Copy Server ID*.

channel\_map
    Maps an IRC channel to a Discord channel.  Format:
    ``"#ircchannel=discord_channel_snowflake_id"``.  Multiple
    ``channel_map`` entries may be listed, one per line.

**Runtime requirements**

The bridge daemon (``discordd``) is a Python 3 script.  The following
packages must be installed on the server before the bridge can start::

    pip3 install 'websockets>=12.0' 'aiohttp>=3.9'

Python 3 development headers are required only at *build* time (for the
``-Dpython=enabled`` Meson option); the pip packages above are the
only runtime dependency.  The bot also requires the **Message Content
Privileged Intent** to be enabled in the Discord Developer Portal.

Hostname resolution (DNS)
~~~~~~~~~~~~~~~~~~~~~~~~~

Ophion uses solely DNS for all hostname/address lookups (no
``/etc/hosts`` or anything else). The DNS servers are taken from
``/etc/resolv.conf``. If this file does not exist or no valid IP
addresses are listed in it, the local host (``127.0.0.1``) is used.

IPv4 as well as IPv6 DNS servers are supported, but it is not possible
to use both IPv4 and IPv6 in ``/etc/resolv.conf``.

For both security and performance reasons, it is recommended that a
caching nameserver such as BIND be run on the same machine as Ophion
and that ``/etc/resolv.conf`` only list ``127.0.0.1``.
