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
    weak built-in DH groups.  Generate with::

        openssl dhparam -out etc/dh.pem 2048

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
            number_per_ident = number;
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

number\_per\_ident
    The amount of clients which may be connected from a single identd
    username on a per-IP basis, globally. Unidented clients all count as
    the same username.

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

exceed\_limit (>)
    Users in this auth{} block can exceed class-wide limitations.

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

no\_tilde (-)
    Users in this auth{} block will not have a tilde added to their
    username if they do not run identd.

need\_ident (+)
    Users in this auth{} block must have identd, otherwise they will be
    rejected.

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

        openssl x509 -in client.crt -noout -sha256 -fingerprint \
          | tr -d ':' | tr 'A-Z' 'a-z' \
          | sed 's/.*=//; s/^/cert_sha256:/'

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
        proxy = boolean;
   };

A listen block specifies what ports a server should listen on.  Multiple
``listen {}`` blocks may be defined; each is processed independently.
Within a single block, ``host``, ``ssl_cert``, ``ssl_key``, and
``sni_name`` are "sticky" state: they apply to every ``port`` and
``sslport`` line that follows them in the same block.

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

    This directive requires both ``ssl_cert`` to also be set in the same
    listen block.  Setting ``sni_name`` without ``ssl_cert`` is silently
    ignored.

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

**How SNI certificate selection works internally**

Ophion delegates all TLS work to the ``ssld`` helper process.  During
startup and on every ``REHASH``, the ircd sends each ssld instance a
configuration message for the global certificate, followed by one message
per ``listen {}`` block that has ``sni_name`` set.  These messages
register named SSL contexts inside ssld.

When a new TLS connection arrives, the OpenSSL/GnuTLS/mbedTLS SNI
callback fires during the handshake.  It looks up the incoming hostname
in the registered context table.  On a hit, it switches the connection to
the matching context (certificate + key + cipher preferences) before the
handshake completes.  On a miss, the default context (global
``serverinfo`` certificate) is used.

Up to 16 per-listener SNI certificates are supported simultaneously.
Attempting to register a 17th will log a warning and fall back to the
global certificate for that listener.

proxy
    A boolean (yes/no).  When ``yes``, every new TCP connection accepted on
    this listener **must** begin with a PROXY protocol version 2 binary
    header.  This header is sent automatically by compliant load balancers
    (HAProxy ``send-proxy-v2``, AWS Network Load Balancer with
    "Proxy Protocol v2" enabled on the target group, nginx
    ``proxy_protocol on;`` in a ``stream {}`` block, etc.) and encodes the
    original client's IP address and port in a compact binary format that
    Ophion reads before any IRC protocol parsing.

    After a successful parse, Ophion replaces the connecting address (the
    load balancer's IP) with the real client IP for all downstream logic:

    * D-line and K-line checks
    * Per-IP throttle and reconnect-rate limiting
    * authd DNS resolution and DNSBL lookups
    * Ban matching, cloaking, ``/whois``, and server notices
    * ``STATS P`` port listing (shows the real IP in snotices)

    **Security gating:** Only connections whose source IP is listed in the
    global ``proxy_trusted {}`` block are accepted on a ``proxy = yes``
    listener.  Connections from any other address are dropped silently.
    This prevents external clients from bypassing IP bans by sending
    hand-crafted PROXY headers directly to the IRC port.

    .. warning::
        Never set ``proxy = yes`` on a listener that is reachable directly
        from the public Internet without also restricting it at the firewall
        level to only your load balancer's IPs.  Firewall rules and
        ``proxy_trusted {}`` are complementary; both layers are recommended.

    For TLS (``sslport``) listeners the PROXY header arrives **before** the
    TLS ``ClientHello``, so the header is consumed from the raw TCP stream
    before the socket is handed to ssld.  The TLS handshake then proceeds
    normally.  This means ``certfp`` (TLS client certificate fingerprints)
    and SNI both continue to work correctly through the load balancer.

    For health-check connections sent by the load balancer itself, the LB
    typically sends a PROXY ``LOCAL`` command (command byte ``0x00``).
    Ophion accepts the connection without replacing the IP, then lets it
    time out normally during the IRC registration phase.  Most LBs close
    health-check connections after a brief TCP handshake, so this is benign.

    Default: ``no``.

**PROXY protocol v2 setup example**

A complete configuration placing Ophion behind an AWS NLB with end-to-end
TLS (the NLB passes TCP through; TLS is terminated by Ophion)::

   /* NLB sends PROXY v2 headers; trust only the LB subnet */
   proxy_trusted {
       ip = "10.0.1.0/24";   /* NLB's private subnet in your VPC */
   };

   /* Public TLS port — expects PROXY v2 from the NLB */
   listen {
       host = "0.0.0.0";
       sslport = 6697;
       proxy = yes;
   };

   /* Direct plaintext port for internal/monitoring access (no PROXY) */
   listen {
       host = "127.0.0.1";
       port = 6667;
   };

**proxy_trusted {} block**

::

   proxy_trusted {
        ip = "cidr";
   };

The ``proxy_trusted {}`` block defines the IP addresses and CIDR ranges of
load balancers that are allowed to present PROXY protocol v2 headers on any
``proxy = yes`` listener.

This block is **global** — it applies to every proxy-enabled listener on the
server.  It is rebuilt completely on every ``REHASH``; no restart is needed
after adding or removing entries.

Each ``ip =`` line accepts a single IPv4 or IPv6 host address or CIDR
prefix::

   proxy_trusted {
       ip = "10.0.0.0/8";          /* all RFC-1918 10.x addresses   */
       ip = "172.16.0.0/12";       /* RFC-1918 172.16-31.x          */
       ip = "192.168.0.0/16";      /* RFC-1918 192.168.x.x          */
       ip = "203.0.113.5";         /* a single specific LB host     */
       ip = "2001:db8:1::/48";     /* an IPv6 prefix                */
   };

If the ``proxy_trusted {}`` block is absent or empty while ``proxy = yes``
is set on a listener, every connection on that listener will be rejected
(because no source is trusted).  This is a safe default — connections will
fail visibly rather than silently passing through with wrong IPs.

**How PROXY v2 parsing works internally**

When a connection is accepted on a ``proxy = yes`` listener:

1. ``accept_precallback()`` checks whether the connecting IP is in the
   trusted proxy list.  If not, the socket is closed immediately.  If yes,
   the normal D-line / throttle / reject-cache checks are skipped for now
   (they apply to the load balancer's IP, not the client's).

2. ``add_connection()`` creates the client structure with the LB IP as a
   placeholder and registers ``proxy_v2_read_cb()`` as a read-ready
   callback.  SSL/wsock proxy setup and authd notification are deferred.

3. ``proxy_v2_read_cb()`` peeks at the socket with ``MSG_PEEK`` until the
   full PROXY v2 header is buffered (minimum 16 bytes for the fixed header,
   up to 52 bytes for a TCP/IPv6 header).  It then:

   a. Validates the 12-byte signature and version nibble.
   b. Parses the address family and extracts ``src_addr`` and ``src_port``.
   c. Consumes exactly the header bytes from the socket buffer; any
      remaining data (e.g. TLS ``ClientHello``) is untouched.
   d. Replaces ``client->localClient->ip`` and ``client->sockhost`` with
      the real source IP and port.
   e. Re-runs D-line, reject-cache, and throttle checks against the real IP.
   f. Calls ``complete_connection()`` which sets up SSL/wsock helpers and
      notifies authd.

4. If the PROXY header has command ``LOCAL`` (value ``0x00``), used for LB
   health checks, address replacement is skipped and the connection proceeds
   with the LB's IP.  The client will time out during IRC registration.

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

    ``oper:auto_op`` (without ``oper:auto_admin``)
        The oper joins with ``+o`` (channel-operator).  Their access
        ceiling is ``CHFL_CHANOP`` — they can only modify ``+o`` and
        below (voice, regular users) and cannot grant or remove ``+q``,
        nor perform owner-level channel operations.  This ceiling also
        applies in god mode (``+G``).

    ``oper:auto_admin``
        The oper joins with ``+q`` (channel-owner, prefix ``.``).
        Full ``CHFL_OWNER`` access; no ceiling.  This privilege
        overrides ``oper:auto_op`` if both are present.

    Neither privilege set (or global ``oper_auto_op = yes`` without
    per-oper override)
        The oper joins with ``+q``; full access (the default).

    IRC server admins (``IsAdmin`` / O-lined with ``admin`` flag) are
    always promoted to ``+q`` and are **never** subject to the
    ``oper:auto_op`` ceiling, regardless of privilege configuration.
    In god mode, server admins can always override everything.

    Users with god mode (``+G``) also receive ``+q`` on channel join
    regardless of this flag (subject to the per-oper ceiling above).

    Both flags work independently; you may enable either, both, or
    neither.

See ``doc/oper-guide/oprivs.rst`` for the full list of per-oper channel
level privileges (``oper:auto_op``, ``oper:auto_admin``, ``oper:god``,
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

blacklist {} block
------------------

::

    blacklist {
    	host = "text";
    	reject_reason = "text";
    };

The blacklist block specifies DNS blacklists to check. Listed clients
will not be allowed to connect. IPv6 clients are not checked against
these.

Multiple blacklists can be specified, in pairs with first host then
reject\_reason.

**blacklist {} variables**

host
    The DNSBL to use.

reject\_reason
    The reason to send to listed clients when disconnecting them.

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
