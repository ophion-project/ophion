/*
 * ophion: next-generation ircd.
 * client.h: Client, user, and server structures; flags and predicates.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2004 ircd-ratbox development team
 * Copyright (C) 2005      William Pitcock and Jilles Tjoelker
 * Copyright (C) 2025-2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifndef OPHION_CLIENT_H
#define OPHION_CLIENT_H

#include "certfp.h"
#include "defaults.h"

#ifdef HAVE_LIBZSTD
# include <zstd.h>
#endif

#include "ircd_defs.h"
#include "channel.h"
#include "dns.h"
#include "snomask.h"
#include "match.h"
#include "ircd.h"
#include "privilege.h"
#include "account.h"

/* -------------------------------------------------------------------------
 * Size constants
 * ---------------------------------------------------------------------- */

/* sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255.ipv6") */
#define HOSTIPLEN   53
#define PASSWDLEN   128
#define CIPHERKEYLEN 64  /* 512-bit key */
#define IDLEN        10  /* UID/SID length including NUL */

/* Target-change tracking */
#define TGCHANGE_NUM         10  /* regular target slots */
#define TGCHANGE_REPLY        5  /* reply target slots */
#define TGCHANGE_INITIAL     10  /* initial free targets (normal) */
#define TGCHANGE_INITIAL_LOW  4  /* initial free targets (possible spambot) */

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

struct ConfItem;
struct Whowas;
struct DNSReply;
struct Listener;
struct Client;
struct User;
struct Server;
struct LocalUser;
struct PreClient;
struct ListClient;
struct scache_entry;
struct ws_ctl;
struct oper_conf;
struct sasl_session;

typedef int SSL_OPEN_CB(struct Client *, int status);

/* -------------------------------------------------------------------------
 * Core structures
 * ---------------------------------------------------------------------- */

/* Registered-user state (shared via refcnt between User and Whowas). */
struct User
{
	op_dlink_list channel;   /* chain of channel membership records */
	op_dlink_list invited;   /* chain of invite records */
	char         *away;      /* away message, or NULL */
	int           refcnt;    /* reference count */

	char         *opername;  /* oper{} block name (challenge in progress) */
	struct PrivilegeSet *privset;

	struct Account *account;
	char suser[NICKLEN + 1]; /* SASL account name */

	op_dlink_list prop_list; /* user property list */
};

/* Per-server state attached to a server client. */
struct Server
{
	struct User        *user;     /* who activated this connection */
	char                by[NICKLEN]; /* nick of activating oper */
	op_dlink_list       servers;  /* servers directly behind this link */
	op_dlink_list       users;    /* clients directly behind this link */
	int                 caps;     /* server capability bitmask */
	char               *fullcaps; /* raw CAPAB string */
	struct scache_entry *nameinfo;
};

/* The central client structure (local or remote). */
struct Client
{
	op_dlink_node  node;         /* link in global_client_list */
	op_dlink_node  lnode;        /* link in serv->users or serv->servers */
	struct User   *user;         /* non-NULL for registered users */
	struct Server *serv;         /* non-NULL for servers */
	struct Client *servptr;      /* server this client sits behind */
	struct Client *from;         /* == self for local clients, never NULL */

	op_dlink_list  whowas_clist; /* whowas chain */

	time_t         tsinfo;       /* nick TS for users; SVINFO for servers */
	unsigned int   umodes;       /* user mode bitmask (UMODE_*) */
	uint64_t       flags;        /* client flags (FLAGS_*) */
	unsigned int   snomask;      /* server-notice mask */

	int            hopcount;     /* hop distance (0 = local) */
	unsigned short status;       /* STAT_* client type */
	unsigned char  handler;      /* dispatch table index */
	unsigned long  serial;       /* one-send-per-nick serial */

	char name[NAMELEN + 1];      /* nick or server name */
	char username[USERLEN + 1];  /* ident username */
	char host[HOSTLEN + 1];      /* resolved hostname or IP */
	char orighost[HOSTLEN + 1];  /* hostname before dynamic spoofing */
	char sockhost[HOSTIPLEN + 1];/* numeric IP address string */
	char info[REALLEN + 1];      /* GECOS / realname */
	char id[IDLEN];              /* UID or SID (empty string if unset) */

	op_dlink_list  on_allow_list; /* clients that have this client on their +g list */

	/* Per-client flood counters (mirrored from LocalUser for remote clients). */
	time_t first_received_message_time;
	int    received_number_of_privmsgs;
	int    flood_noticed;

	struct LocalUser *localClient; /* non-NULL for locally connected clients */
	struct PreClient *preClient;   /* non-NULL during connection registration */

	time_t  large_ctcp_sent; /* time a large-group CTCP was sent (flood leniency) */
	char   *certfp;          /* TLS certificate fingerprint, or NULL */
};

/* Per-connection state (only allocated for locally connected clients). */
struct LocalUser
{
	op_dlink_node tnode;    /* link in unknown_list / lclient_list / serv_list */
	op_dlink_list connids;  /* active connection IDs */

	/* Join/leave spambot detection. */
	time_t last_join_time;
	time_t last_leave_time;
	int    join_leave_count;
	int    oper_warn_count_down;

	time_t last_caller_id_time;

	/* IRCX DATA/WHISPER rate limiting. */
	time_t last_data_time;
	int    data_count;
	time_t last_whisper_time;
	int    whisper_count;

	/* Global per-user flood tracking (KICK / MODE / PROP operations).
	 * Channel-level overrides use the per-membership counters. */
	time_t flood_kick_time;
	int    flood_kick_count;
	time_t flood_mode_time;
	int    flood_mode_count;
	time_t flood_prop_time;
	int    flood_prop_count;

	time_t lasttime;   /* time of last parsed message */
	time_t firsttime;  /* time of connection */

	/* I/O queues. */
	op_sendbuf_t buf_sendq;
	buf_head_t   buf_recvq;

	/* Traffic statistics. */
	uint32_t sendM;    /* protocol messages sent */
	uint32_t sendK;    /* kilobytes sent */
	uint32_t receiveM; /* protocol messages received */
	uint32_t receiveK; /* kilobytes received */
	uint16_t sendB;    /* byte counter (accumulates to sendK) */
	uint16_t receiveB; /* byte counter (accumulates to receiveK) */

	struct Listener    *listener;   /* listener this client was accepted on */
	struct ConfItem    *att_conf;   /* attached I-line / auth{} block */
	struct server_conf *att_sconf;  /* attached connect{} block */

	struct op_sockaddr_storage ip;  /* real IP address */
	time_t last_nick_change;
	int    number_of_nick_changes;

	char *passwd;       /* connect password (cleared after registration) */
	char *auth_user;    /* authd-supplied username */
	char *challenge;    /* CHALLENGE response nonce */
	char *fullcaps;     /* raw client CAPAB string */
	char *cipher_string;/* TLS cipher suite string */

	/*
	 * All TLS certificate fingerprints for this local client, one slot per
	 * hash method, indexed by CERTFP_IDX_* constants from certfp.h.
	 * NULL until the ssld 'F' message for that method is received.
	 *
	 * client->certfp (on the Client struct) is a separate copy of the slot
	 * matching certfp_method, kept for S2S propagation and remote-client
	 * code paths that cannot reach localClient.
	 */
	char *certfps[CERTFP_IDX_COUNT];

	int       caps;           /* IRCv3 client capability bitmask */
	uint8_t   cap_bucket;     /* index into per-channel wire[] capability bucket */
	uint8_t   _pad[3];        /* alignment padding */
	op_fde_t *F;              /* socket descriptor */

	time_t chal_time;         /* CHALLENGE expiry */
	time_t next_away;         /* earliest permitted next AWAY */
	time_t last;              /* last activity (command seen) */

	op_dlink_list allow_list;   /* clients allowed through +g */
	op_dlink_list monitor_list; /* nicks being monitored */

	int    sent_parsed;   /* messages parsed in this second (flood check) */
	time_t last_knock;    /* time of last KNOCK */
	uint32_t random_ping; /* outstanding ping cookie */

	/* Target-change tracking (fnv32 of use_id(target_p)):
	 * slots 0..TGCHANGE_NUM-1 are regular; TGCHANGE_NUM..+TGCHANGE_REPLY-1 are reply. */
	uint32_t     targets[TGCHANGE_NUM + TGCHANGE_REPLY];
	unsigned int targets_free;
	time_t       target_last;

	/* Misc rate limiting. */
	time_t       ratelimit;
	unsigned int join_who_credits;

	struct ListClient *safelist_data;

	char *mangledhost; /* mangled hostname (host-mangling module), or NULL */

	struct _ssl_ctl *ssl_ctl;       /* associated SSL daemon */
	struct ws_ctl   *ws_ctl;        /* associated WebSocket daemon */
	SSL_OPEN_CB     *ssl_callback;  /* called when TLS handshake completes */
	uint32_t         localflags;    /* LFLAGS_* */
	uint16_t         cork_count;    /* send-cork nesting depth */
	struct ev_entry *event;         /* associated timer event */

	struct sasl_session *sess;

	/* Set by SASL when the client pre-authenticated as an oper;
	 * register_local_user() calls oper_up() when it sees this.
	 * pending_oper_method names the auth path ("SASL PLAIN", "SASL EXTERNAL"). */
	struct oper_conf *pending_oper;
	const char       *pending_oper_method;

#ifdef HAVE_LIBZSTD
	/* zstd link compression (server-to-server only).
	 * Streams are NULL until STARTCOMPRESS negotiation completes. */
	ZSTD_CStream          *zstd_cstream;   /* send-side compressor   */
	ZSTD_DStream          *zstd_dstream;   /* recv-side decompressor */
	void                  *zstd_obuf;      /* compressed output buf  */
	size_t                 zstd_obuf_sz;   /* size of zstd_obuf      */
	size_t                 zstd_pending;   /* bytes in zstd_obuf[0..zstd_pending)
	                                        * awaiting socket write after EAGAIN */
	bool                   zstd_send_active; /* send compression on  */
	bool                   zstd_recv_active; /* recv decompression on */
	size_t                 zstd_plain_drain; /* bytes in buf_sendq at activation
	                                          * time that must be flushed plain
	                                          * before compression begins        */
#endif

	/* msgpack framing (server-to-server only).
	 * Activated via STARTMSGPACK; replaces \r\n text lines with
	 * length-prefixed MessagePack frames on the wire. */
	bool     msgpack_send_active;     /* send side: emit msgpack frames    */
	bool     msgpack_recv_active;     /* recv side: consume msgpack frames */
	size_t   msgpack_plain_drain;     /* bytes in buf_sendq at activation
	                                   * time to flush plain before encoding */
	char    *msgpack_send_tail;       /* partial IRC line from last drain  */
	size_t   msgpack_send_tail_len;   /* bytes in msgpack_send_tail        */
	uint8_t *msgpack_send_pbuf;       /* encoded frames pending socket write
	                                   * after EAGAIN (lazily allocated)   */
	size_t   msgpack_send_pbuf_len;   /* total bytes in pending buffer     */
	size_t   msgpack_send_pbuf_off;   /* bytes already flushed from pbuf   */
	char    *msgpack_recv_buf;        /* frame reassembly buffer           */
	size_t   msgpack_recv_len;        /* bytes currently in recv buffer    */
	size_t   msgpack_recv_cap;        /* allocated capacity of recv buffer */

	/* GeoIP data populated by geoip_lookup_client() at registration time.
	 * All strings are NUL-terminated; unknown fields are empty / zero.    */
	char     geoip_country[3];   /* ISO 3166-1 alpha-2, e.g. "US"         */
	char     geoip_region[64];   /* state / region, e.g. "California"     */
	char     geoip_city[64];     /* city name, e.g. "Los Angeles"         */
	uint32_t geoip_asn;          /* Autonomous System Number; 0 = unknown */
	char     geoip_asorg[64];    /* AS organisation, e.g. "Google LLC"    */
};

/* Authentication state during connection registration. */
struct AuthClient
{
	uint32_t cid;      /* authd query ID */
	time_t   timeout;  /* when to abort the authd query */
	bool     accepted; /* authd accepted the client */
	char     cause;    /* rejection cause character */
	char    *data;     /* rejection data payload */
	char    *reason;   /* rejection reason string */
	int      flags;    /* AUTHC_F_* */
};

#define AUTHC_F_DEFERRED 0x01
#define AUTHC_F_COMPLETE 0x02
#define AUTHC_F_NOLOG    0x04  /* suppress SNO_REJ oper notice on rejection */

/* Ephemeral state held during connection registration (freed when registered). */
struct PreClient
{
	char spoofnick[NICKLEN + 1];
	char spoofuser[USERLEN + 1];
	char spoofhost[HOSTLEN + 1];

	struct AuthClient auth;

	struct op_sockaddr_storage lip; /* local side of the connection */

	char id[IDLEN]; /* candidate UID/SID (unverified) */
};

/* State for an in-progress LIST response. */
struct ListClient
{
	char        *chname;
	unsigned int users_min, users_max;
	time_t       created_min, created_max, topic_min, topic_max;
	int          operspy;
};

/* -------------------------------------------------------------------------
 * Client status codes (Client.status)
 * ---------------------------------------------------------------------- */

#define STAT_CONNECTING  0x01
#define STAT_HANDSHAKE   0x02
#define STAT_ME          0x04
#define STAT_UNKNOWN     0x08
#define STAT_REJECT      0x10
#define STAT_SERVER      0x20
#define STAT_CLIENT      0x40

/* -------------------------------------------------------------------------
 * Status predicates
 * ---------------------------------------------------------------------- */

#define IsRegisteredUser(x)  ((x)->status == STAT_CLIENT)
#define IsRegistered(x)      (((x)->status > STAT_UNKNOWN) && ((x)->status != STAT_REJECT))
#define IsConnecting(x)      ((x)->status == STAT_CONNECTING)
#define IsHandshake(x)       ((x)->status == STAT_HANDSHAKE)
#define IsMe(x)              ((x)->status == STAT_ME)
#define IsUnknown(x)         ((x)->status == STAT_UNKNOWN)
#define IsServer(x)          ((x)->status == STAT_SERVER)
#define IsClient(x)          ((x)->status == STAT_CLIENT)
#define IsReject(x)          ((x)->status == STAT_REJECT)
#define IsAnyServer(x)       (IsServer(x) || IsHandshake(x) || IsConnecting(x))

#define IsOper(x)            ((x)->umodes & UMODE_OPER)
#define IsAdmin(x)           ((x)->umodes & UMODE_ADMIN)

/* -------------------------------------------------------------------------
 * Status mutators
 * ---------------------------------------------------------------------- */

#define SetReject(x)         {(x)->status = STAT_REJECT;      (x)->handler = UNREGISTERED_HANDLER;}
#define SetConnecting(x)     {(x)->status = STAT_CONNECTING;  (x)->handler = UNREGISTERED_HANDLER;}
#define SetHandshake(x)      {(x)->status = STAT_HANDSHAKE;   (x)->handler = UNREGISTERED_HANDLER;}
#define SetMe(x)             {(x)->status = STAT_ME;          (x)->handler = UNREGISTERED_HANDLER;}
#define SetUnknown(x)        {(x)->status = STAT_UNKNOWN;     (x)->handler = UNREGISTERED_HANDLER;}
#define SetServer(x)         {(x)->status = STAT_SERVER;      (x)->handler = SERVER_HANDLER;}
#define SetClient(x)         {(x)->status = STAT_CLIENT;      (x)->handler = IsOperGeneral((x)) ? OPER_HANDLER : CLIENT_HANDLER;}
#define SetRemoteClient(x)   {(x)->status = STAT_CLIENT;      (x)->handler = RCLIENT_HANDLER;}

/* Parser routing bitmasks. */
#define STAT_CLIENT_PARSE  (STAT_UNKNOWN | STAT_CLIENT)
#define STAT_SERVER_PARSE  (STAT_CONNECTING | STAT_HANDSHAKE | STAT_SERVER)
#define PARSE_AS_CLIENT(x) ((x)->status & STAT_CLIENT_PARSE)
#define PARSE_AS_SERVER(x) ((x)->status & STAT_SERVER_PARSE)

/* -------------------------------------------------------------------------
 * TS6 protocol helpers
 * ---------------------------------------------------------------------- */

#define TS_CURRENT    6
#define TS_MIN        6
#define TS_DOESTS     0x10000000
#define DoesTS(x)     ((x)->tsinfo & TS_DOESTS)

/* True if the client has a UID/SID assigned. */
#define has_id(source)    ((source)->id[0] != '\0')
/* Return UID if set, else fall back to name. */
#define use_id(source)    ((source)->id[0] != '\0' ? (source)->id : (source)->name)
/* Use UID when talking to a TS6 server, else use name. */
#define get_id(source, target) \
	((IsServer((target)->from) && has_id((target)->from)) ? \
	 use_id(source) : (source)->name)

/* -------------------------------------------------------------------------
 * Client flags (Client.flags, uint64_t)
 * ---------------------------------------------------------------------- */

#define FLAGS_PINGSENT      0x00000001  /* unreplied PING sent */
#define FLAGS_DEAD          0x00000002  /* local socket dead — exiting soon */
#define FLAGS_KILLED        0x00000004  /* suppress outbound QUIT */
#define FLAGS_SENTUSER      0x00000008  /* client sent USER command */
#define FLAGS_CLICAP        0x00000010  /* in CAP negotiation, waiting for CAP END */
#define FLAGS_CLOSING       0x00000020  /* set when closing, suppresses write errors */
#define FLAGS_PING_COOKIE   0x00000040  /* sent PING cookie */
#define FLAGS_GOTID         0x00000080  /* successful ident lookup */
#define FLAGS_FLOODDONE     0x00000100  /* flood grace period over / reported */
#define FLAGS_NORMALEX      0x00000200  /* client exited normally */
#define FLAGS_MARK          0x00000400  /* administrative mark */
#define FLAGS_HIDDEN        0x00000800  /* hidden server */
#define FLAGS_EOB           0x00001000  /* sent/received End of Burst */
#define FLAGS_MYCONNECT     0x00002000  /* locally connected */
#define FLAGS_IOERROR       0x00004000  /* I/O error occurred */
#define FLAGS_SERVICE       0x00008000  /* network service */
#define FLAGS_TGCHANGE      0x00010000  /* target-change slot can be cleared */
#define FLAGS_DYNSPOOF      0x00020000  /* dynamic hostname spoof (opers see real IP) */
#define FLAGS_TGEXCESSIVE   0x00040000  /* target changes have been excessive */
#define FLAGS_CLICAP_DATA   0x00080000  /* requested CAP LS 302 */
#define FLAGS_EXTENDCHANS   0x00100000
#define FLAGS_EXEMPTRESV    0x00200000
#define FLAGS_EXEMPTKLINE   0x00400000
#define FLAGS_EXEMPTFLOOD   0x00800000
#define FLAGS_IP_SPOOFING   0x01000000
#define FLAGS_EXEMPTSPAMBOT 0x02000000
#define FLAGS_EXEMPTSHIDE   0x04000000
#define FLAGS_EXEMPTJUPE    0x08000000
#define FLAGS_IRCX          0x10000000  /* client sent IRCX command */
#define FLAGS_GAGGED        0x20000000  /* gagged by oper (+g) */
#define FLAGS_NAMESX        0x40000000  /* PROTOCTL NAMESX: send all prefixes in NAMES */

/* IRCX flag accessors */
#define IsIRCX(x)     ((x)->flags & FLAGS_IRCX)
#define SetIRCX(x)    ((x)->flags |= FLAGS_IRCX)
#define ClearIRCX(x)  ((x)->flags &= ~FLAGS_IRCX)

/* Gag flag accessors */
#define IsGagged(x)   ((x)->flags & FLAGS_GAGGED)
#define SetGagged(x)  ((x)->flags |= FLAGS_GAGGED)
#define ClearGagged(x) ((x)->flags &= ~FLAGS_GAGGED)

/* NAMESX flag accessors */
#define IsNAMESX(x)     ((x)->flags & FLAGS_NAMESX)
#define SetNAMESX(x)    ((x)->flags |= FLAGS_NAMESX)
#define ClearNAMESX(x)  ((x)->flags &= ~FLAGS_NAMESX)

/* -------------------------------------------------------------------------
 * Local-client flags (LocalUser.localflags)
 * ---------------------------------------------------------------------- */

#define LFLAGS_SSL      0x00000001
#define LFLAGS_FLUSH    0x00000002
#define LFLAGS_CORK     0x00000004
#define LFLAGS_SCTP     0x00000008
#define LFLAGS_INSECURE 0x00000010  /* TLS, but pre-registration and unverified */

/* -------------------------------------------------------------------------
 * User mode flags (Client.umodes)
 * ---------------------------------------------------------------------- */

#define UMODE_SERVNOTICE  0x0001  /* receive server notices */
#define UMODE_WALLOP      0x0002  /* receive wallops */
#define UMODE_INVISIBLE   0x0008  /* invisible */
#define UMODE_LOCOPS      0x0020  /* receive locops */
#define UMODE_SERVICE     0x0040  /* network service */
#define UMODE_DEAF        0x0080  /* channel deaf */
#define UMODE_NOFORWARD   0x0100  /* do not forward to another channel */
#define UMODE_OPER        0x1000  /* IRC operator */
#define UMODE_ADMIN       0x2000  /* server administrator */
#define UMODE_SSLCLIENT   0x4000  /* connected via TLS */
#define UMODE_HIDEOPER    0x8000  /* hide oper/admin status (+H, oper-only) */

#define DEFAULT_OPER_UMODES \
	(UMODE_SERVNOTICE | UMODE_WALLOP | UMODE_LOCOPS)
#define DEFAULT_OPER_SNOMASK SNO_GENERAL

/* -------------------------------------------------------------------------
 * Flag predicates and mutators
 * ---------------------------------------------------------------------- */

#define IsPerson(x)          (IsClient(x) && (x)->user != NULL)
#define HasServlink(x)       ((x)->flags &  FLAGS_SERVLINK)
#define SetServlink(x)       ((x)->flags |= FLAGS_SERVLINK)
#define MyConnect(x)         ((x)->flags &  FLAGS_MYCONNECT)
#define SetMyConnect(x)      ((x)->flags |= FLAGS_MYCONNECT)
#define ClearMyConnect(x)    ((x)->flags &= ~FLAGS_MYCONNECT)
#define MyClient(x)          (MyConnect(x) && IsClient(x))

#define SetMark(x)           ((x)->flags |= FLAGS_MARK)
#define ClearMark(x)         ((x)->flags &= ~FLAGS_MARK)
#define IsMarked(x)          ((x)->flags &  FLAGS_MARK)
#define SetHidden(x)         ((x)->flags |= FLAGS_HIDDEN)
#define ClearHidden(x)       ((x)->flags &= ~FLAGS_HIDDEN)
#define IsHidden(x)          ((x)->flags &  FLAGS_HIDDEN)
#define ClearEob(x)          ((x)->flags &= ~FLAGS_EOB)
#define SetEob(x)            ((x)->flags |= FLAGS_EOB)
#define HasSentEob(x)        ((x)->flags &  FLAGS_EOB)

#define IsDead(x)            ((x)->flags &  FLAGS_DEAD)
#define SetDead(x)           ((x)->flags |= FLAGS_DEAD)
#define IsClosing(x)         ((x)->flags &  FLAGS_CLOSING)
#define SetClosing(x)        ((x)->flags |= FLAGS_CLOSING)
#define IsIOError(x)         ((x)->flags &  FLAGS_IOERROR)
#define SetIOError(x)        ((x)->flags |= FLAGS_IOERROR)
#define IsAnyDead(x)         (IsIOError(x) || IsDead(x) || IsClosing(x))

#define IsTGChange(x)        ((x)->flags &  FLAGS_TGCHANGE)
#define SetTGChange(x)       ((x)->flags |= FLAGS_TGCHANGE)
#define ClearTGChange(x)     ((x)->flags &= ~FLAGS_TGCHANGE)
#define IsDynSpoof(x)        ((x)->flags &  FLAGS_DYNSPOOF)
#define SetDynSpoof(x)       ((x)->flags |= FLAGS_DYNSPOOF)
#define ClearDynSpoof(x)     ((x)->flags &= ~FLAGS_DYNSPOOF)
#define IsTGExcessive(x)     ((x)->flags &  FLAGS_TGEXCESSIVE)
#define SetTGExcessive(x)    ((x)->flags |= FLAGS_TGEXCESSIVE)
#define ClearTGExcessive(x)  ((x)->flags &= ~FLAGS_TGEXCESSIVE)

/* Local-client flag accessors. */
#define IsSSL(x)       ((x)->localClient->localflags &  LFLAGS_SSL)
#define SetSSL(x)      ((x)->localClient->localflags |= LFLAGS_SSL)
#define ClearSSL(x)    ((x)->localClient->localflags &= ~LFLAGS_SSL)
#define IsFlush(x)     ((x)->localClient->localflags &  LFLAGS_FLUSH)
#define SetFlush(x)    ((x)->localClient->localflags |= LFLAGS_FLUSH)
#define ClearFlush(x)  ((x)->localClient->localflags &= ~LFLAGS_FLUSH)
#define IsSCTP(x)      ((x)->localClient->localflags &  LFLAGS_SCTP)
#define SetSCTP(x)     ((x)->localClient->localflags |= LFLAGS_SCTP)
#define ClearSCTP(x)   ((x)->localClient->localflags &= ~LFLAGS_SCTP)
#define IsInsecure(x)  ((x)->localClient->localflags &  LFLAGS_INSECURE)
#define SetInsecure(x) ((x)->localClient->localflags |= LFLAGS_INSECURE)
#define ClearInsecure(x) ((x)->localClient->localflags &= ~LFLAGS_INSECURE)

/* Oper predicates. */
#define MyOper(x)            (MyConnect(x) && IsOper(x))
#define SetOper(x)           ((x)->umodes |= UMODE_OPER)
#define ClearOper(x)         ((x)->umodes &= ~(UMODE_OPER | UMODE_ADMIN))

/* Umode predicates. */
#define IsInvisible(x)       ((x)->umodes &  UMODE_INVISIBLE)
#define SetInvisible(x)      ((x)->umodes |= UMODE_INVISIBLE)
#define ClearInvisible(x)    ((x)->umodes &= ~UMODE_INVISIBLE)
#define IsSSLClient(x)       ((x)->umodes &  UMODE_SSLCLIENT)
#define SetSSLClient(x)      ((x)->umodes |= UMODE_SSLCLIENT)
#define ClearSSLClient(x)    ((x)->umodes &= ~UMODE_SSLCLIENT)
#define SendWallops(x)       ((x)->umodes &  UMODE_WALLOP)
#define SendLocops(x)        ((x)->umodes &  UMODE_LOCOPS)
#define SendServNotice(x)    ((x)->umodes &  UMODE_SERVNOTICE)
#define IsService(x)         ((x)->umodes &  UMODE_SERVICE)
#define IsDeaf(x)            ((x)->umodes &  UMODE_DEAF)
#define IsNoForward(x)       ((x)->umodes &  UMODE_NOFORWARD)
#define IsHideOper(x)        ((x)->umodes &  UMODE_HIDEOPER)
#define SetHideOper(x)       ((x)->umodes |= UMODE_HIDEOPER)
#define ClearHideOper(x)     ((x)->umodes &= ~UMODE_HIDEOPER)

#define SetGotId(x)          ((x)->flags |= FLAGS_GOTID)
#define IsGotId(x)           (((x)->flags & FLAGS_GOTID) != 0)

#define IsExemptKline(x)     ((x)->flags &  FLAGS_EXEMPTKLINE)
#define SetExemptKline(x)    ((x)->flags |= FLAGS_EXEMPTKLINE)
#define IsExemptFlood(x)     ((x)->flags &  FLAGS_EXEMPTFLOOD)
#define SetExemptFlood(x)    ((x)->flags |= FLAGS_EXEMPTFLOOD)
#define IsExemptSpambot(x)   ((x)->flags &  FLAGS_EXEMPTSPAMBOT)
#define SetExemptSpambot(x)  ((x)->flags |= FLAGS_EXEMPTSPAMBOT)
#define IsExemptShide(x)     ((x)->flags &  FLAGS_EXEMPTSHIDE)
#define SetExemptShide(x)    ((x)->flags |= FLAGS_EXEMPTSHIDE)
#define IsExemptJupe(x)      ((x)->flags &  FLAGS_EXEMPTJUPE)
#define SetExemptJupe(x)     ((x)->flags |= FLAGS_EXEMPTJUPE)
#define IsExemptResv(x)      ((x)->flags &  FLAGS_EXEMPTRESV)
#define SetExemptResv(x)     ((x)->flags |= FLAGS_EXEMPTRESV)
#define IsIPSpoof(x)         ((x)->flags &  FLAGS_IP_SPOOFING)
#define SetIPSpoof(x)        ((x)->flags |= FLAGS_IP_SPOOFING)
#define IsExtendChans(x)     ((x)->flags &  FLAGS_EXTENDCHANS)
#define SetExtendChans(x)    ((x)->flags |= FLAGS_EXTENDCHANS)

/* Flood grace period: over for users, mentioned-in-notice for servers. */
#define IsFloodDone(x)       ((x)->flags &  FLAGS_FLOODDONE)
#define SetFloodDone(x)      ((x)->flags |= FLAGS_FLOODDONE)

/* Cork operates on the uplink when the client is remote. */
#define IsCork(x)   (MyConnect(x) ? (x)->localClient->cork_count       : (x)->from->localClient->cork_count)
#define SetCork(x)  (MyConnect(x) ? (x)->localClient->cork_count++     : (x)->from->localClient->cork_count++)
#define ClearCork(x)(MyConnect(x) ? (x)->localClient->cork_count--     : (x)->from->localClient->cork_count--)

/* -------------------------------------------------------------------------
 * get_client_name() show-IP modes
 * ---------------------------------------------------------------------- */

#define HIDE_IP 0
#define SHOW_IP 1
#define MASK_IP 2

/* -------------------------------------------------------------------------
 * Ban type enum
 * ---------------------------------------------------------------------- */

enum { D_LINED, K_LINED };

/* -------------------------------------------------------------------------
 * Caller-ID accept list
 * ---------------------------------------------------------------------- */

#define accept_message(s, t) \
	((s) == (t) || op_dlinkFind((s), &((t)->localClient->allow_list)))

/* -------------------------------------------------------------------------
 * Function declarations
 * ---------------------------------------------------------------------- */

void init_client(void);
struct Client *make_client(struct Client *from);
void free_pre_client(struct Client *client_p);

/* Ban / line enforcement */
void check_banned_lines(void);
void check_klines(void);
void check_one_kline(struct ConfItem *kline);
void check_dlines(void);
void check_xlines(void);
void notify_banned_client(struct Client *client_p, struct ConfItem *aconf, int ban);

/* Forced nick-change */
void resv_nick_fnc(const char *mask, const char *reason, int temp_time);
bool server_link_nick_fnc(const char *server_name);

/* Client name formatting */
const char *get_client_name(struct Client *client_p, int show_ip);
const char *log_client_name(struct Client *target_p, int show_ip);

/* IP visibility */
int show_ip(struct Client *source_p, struct Client *target_p);
int show_ip_conf(struct ConfItem *aconf, struct Client *source_p);
int show_ip_whowas(struct Whowas *whowas, struct Client *source_p);

/* Remote-connect test */
int is_remote_connect(struct Client *client_p);

/* Client lookup */
struct Client *find_person(const char *name);
struct Client *find_named_person(const char *name);
struct Client *find_chasing(struct Client *source_p, const char *user, int *chasing);
struct Client *next_client(struct Client *next_p, const char *name);

/* Nick validation */
int clean_nick(const char *nick, int loc_client, int allow_utf8);

/* User / server structure management */
struct User   *make_user(struct Client *client_p);
struct Server *make_server(struct Client *client_p);
void           free_user(struct User *user, struct Client *client_p);

/* Away message management */
void allocate_away(struct Client *client_p);
void free_away(struct Client *client_p);

/* Caller-ID accept list */
void del_all_accepts(struct Client *client_p);

/* Connection lifecycle */
int  exit_client(struct Client *client_p, struct Client *source_p,
		 struct Client *from, const char *comment);
void error_exit_client(struct Client *client_p, int error);
void close_connection(struct Client *client_p);
void dead_link(struct Client *client_p, int sendqex);

/* Memory accounting */
void count_local_client_memory(size_t *count, size_t *memory);
void count_remote_client_memory(size_t *count, size_t *memory);

/* UID generation */
void  init_uid(void);
char *generate_uid(void);

/* Connection-ID management */
uint32_t connid_get(struct Client *client_p);
void     connid_put(uint32_t id);
void     client_release_connids(struct Client *client_p);

#endif /* OPHION_CLIENT_H */
