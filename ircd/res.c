/*
 * ircd/res.c — lightweight async DNS resolver
 *
 * Copyright (C) 2024-2026 Ophion IRC development team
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *
 * Replaces the legacy res.c + reslib.c (1985 BSD libresolv heritage) with
 * a clean, self-contained implementation.  The public interface in res.h
 * and the DNSQuery/DNSReply callback protocol are preserved so dns.c and
 * its callers (authproc.c, s_newconf.c) need no changes.
 *
 * Design overview:
 *   - Single non-blocking UDP socket for plain DNS queries.
 *   - When secure_dns is enabled, a persistent TLS-over-TCP connection
 *     (RFC 7858, port 853) replaces UDP.  Queries are framed with a 2-byte
 *     big-endian length prefix; replies are reassembled from the TCP stream.
 *     Reconnection uses exponential backoff (2 s … 60 s).
 *   - Each in-flight query is a `struct dns_req` on a doubly-linked list.
 *   - A recurring timer event drives timeout / exponential-backoff retry.
 *   - Forward-confirmed reverse DNS: a PTR reply triggers an A/AAAA forward
 *     query; only if the address matches the original IP is the hostname
 *     accepted.
 *   - /etc/resolv.conf is parsed at startup and on restart_resolver().
 *     Nameservers with repeated failures are temporarily deprioritised.
 *
 * DNS wire format refs: RFC 1035 §3, RFC 3596 (AAAA + ip6.arpa PTR),
 *                       RFC 6891 (EDNS0), RFC 7858 (DoT).
 */

#define _GNU_SOURCE 1
#include "stdinc.h"
#include "res.h"
#include "ircd_defs.h"
#include "ircd.h"
#include "logger.h"
#include "s_assert.h"

#include <netdb.h>
#include <ctype.h>

/* =========================================================================
 * DNS wire-format constants
 * ====================================================================== */

#define DNS_HDR_SIZE     12     /* fixed header size                       */
#define DNS_MAXPKT      1232    /* EDNS0 UDP payload size (RFC 8085 §3.2)  */
#define DNS_MAXLABEL     63     /* max label length                        */
#define DNS_PTR_HI       0xC0  /* top 2 bits set → compression pointer    */
#define DNS_CLASS_IN     1

/* Record types — numeric values match the IANA registry */
#define DNS_TYPE_A       1
#define DNS_TYPE_CNAME   5
#define DNS_TYPE_PTR     12
#define DNS_TYPE_AAAA    28
#define DNS_TYPE_OPT     41    /* EDNS0 OPT pseudo-RR (RFC 6891)          */
#define DNS_EDNS_PAYLOAD 1232  /* advertised UDP payload size              */

/* Response codes */
#define DNS_RC_NOERR     0
#define DNS_RC_SERVFAIL  2
#define DNS_RC_NXDOMAIN  3
#define DNS_RC_NOTIMP    4
#define DNS_RC_REFUSED   5

/* Query lifecycle */
#define DNS_INITIAL_TIMEOUT  4   /* seconds before first retry        */
#define DNS_MAX_RETRIES      3   /* retries before giving up          */
#define DNS_TIMER_INTERVAL   1   /* seconds between timeout-loop runs */
#define DNS_MAX_ANSWERS     64   /* cap on answer RRs parsed per reply */

/*
 * High bit of dns_req.type is used internally to mark a forward-confirmation
 * query that was spawned after a PTR reply.  Not a real DNS type.
 */
#define DNS_FLAG_FCRDNS  0x8000

/* =========================================================================
 * DNS header field accessors (byte-level; safe on all arches)
 * ====================================================================== */

static inline uint16_t
hdr_u16(const unsigned char *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

static inline void
hdr_put_u16(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)v;
}

#define HDR_ID(pkt)      hdr_u16((const unsigned char *)(pkt))
#define HDR_FLAGS(pkt)   hdr_u16((const unsigned char *)(pkt) + 2)
#define HDR_QDCOUNT(pkt) hdr_u16((const unsigned char *)(pkt) + 4)
#define HDR_ANCOUNT(pkt) hdr_u16((const unsigned char *)(pkt) + 6)
#define HDR_QR(pkt)      (HDR_FLAGS(pkt) >> 15)
#define HDR_OPCODE(pkt)  ((HDR_FLAGS(pkt) >> 11) & 0xf)
#define HDR_TC(pkt)      ((HDR_FLAGS(pkt) >> 9) & 1)
#define HDR_RCODE(pkt)   (HDR_FLAGS(pkt) & 0xf)

/* =========================================================================
 * Global resolver state (exported via res.h)
 * ====================================================================== */

struct op_sockaddr_storage irc_nsaddr_list[IRCD_MAXNS];
int irc_nscount   = 0;   /* all configured nameservers (any address family) */
int irc_v4nscount = 0;   /* IPv4-only nameserver count */

/* Search domain from resolv.conf (static — not exported) */
static char irc_domain[IRCD_RES_HOSTLEN + 1];

/* =========================================================================
 * DNS name codec
 * ====================================================================== */

/*
 * dns_name_encode — encode a dotted hostname into DNS wire-format labels.
 *
 * Writes a sequence of (length, octets) label pairs followed by a NUL root
 * label into dst[0..dstlen-1].  Returns the number of bytes written, or -1
 * if the name is malformed or dst is too small.
 */
static int
dns_name_encode(unsigned char *dst, size_t dstlen, const char *name)
{
	unsigned char *p   = dst;
	unsigned char *end = dst + dstlen;
	const char    *src = name;

	while (*src) {
		const char *dot    = src;
		while (*dot && *dot != '.')
			dot++;

		size_t lablen = (size_t)(dot - src);

		if (lablen == 0) {
			/* trailing dot or consecutive dots — skip */
			src = dot + (*dot == '.' ? 1 : 0);
			continue;
		}
		if (lablen > DNS_MAXLABEL)
			return -1;
		if (p + 1 + lablen >= end)   /* need room for len byte + data + NUL */
			return -1;

		*p++ = (unsigned char)lablen;
		memcpy(p, src, lablen);
		p  += lablen;
		src = dot + (*dot == '.' ? 1 : 0);
	}

	if (p >= end)
		return -1;
	*p++ = 0;   /* root label */
	return (int)(p - dst);
}

/*
 * dns_name_decode — decode a (possibly compressed) DNS name from a packet.
 *
 * msg/msglen: the full DNS message buffer.
 * off:        byte offset within msg where the name starts.
 * dst/dstlen: output buffer for the dotted-label ASCII name.
 *
 * Returns the number of bytes consumed at position off (not counting pointer
 * chain length), or -1 on malformed input.  dst is NUL-terminated on success.
 */
static int
dns_name_decode(const unsigned char *msg, size_t msglen,
                size_t off, char *dst, size_t dstlen)
{
	const unsigned char *p        = msg + off;
	const unsigned char *msg_end  = msg + msglen;
	char                *d        = dst;
	char                *d_end    = dst + dstlen;
	int                  jumped   = 0;
	size_t               consumed = 0;
	int                  hops     = 0;   /* loop guard */

	while (p < msg_end) {
		unsigned int n = (unsigned int)*p;

		if ((n & DNS_PTR_HI) == DNS_PTR_HI) {
			/* Compression pointer: 2-byte offset */
			if (p + 1 >= msg_end)
				return -1;
			if (!jumped)
				consumed = (size_t)(p - (msg + off)) + 2;
			size_t new_off = ((n & 0x3F) << 8) | (unsigned int)p[1];
			if (new_off >= msglen)
				return -1;
			p      = msg + new_off;
			jumped = 1;
			if (++hops > 16)
				return -1;   /* pointer loop */

		} else if ((n & DNS_PTR_HI) == 0) {
			/* Ordinary label */
			p++;
			if (n == 0)
				break;   /* root label — done */
			if (p + n > msg_end)
				return -1;
			/* dot separator between labels */
			if (d != dst) {
				if (d >= d_end - 1)
					return -1;
				*d++ = '.';
			}
			if ((size_t)(d_end - d) <= n)
				return -1;
			for (unsigned int i = 0; i < n; i++)
				*d++ = (char)tolower((unsigned char)*p++);

		} else {
			return -1;   /* unknown label type */
		}
	}

	if (d >= d_end)
		return -1;
	*d = '\0';

	if (!jumped)
		consumed = (size_t)(p - (msg + off));
	return (int)consumed;
}

/*
 * dns_name_skip — return the number of bytes consumed by a DNS name at
 * position off in the message without decoding it.  Returns -1 on error.
 */
static int
dns_name_skip(const unsigned char *msg, size_t msglen, size_t off)
{
	const unsigned char *p     = msg + off;
	const unsigned char *end   = msg + msglen;
	const unsigned char *start = p;

	while (p < end) {
		unsigned int n = (unsigned int)*p;
		if ((n & DNS_PTR_HI) == DNS_PTR_HI) {
			if (p + 1 >= end)
				return -1;
			return (int)((p - start) + 2);   /* pointer: 2 bytes */
		} else if ((n & DNS_PTR_HI) == 0) {
			p++;
			if (n == 0)
				return (int)(p - start);
			if (p + n > end)
				return -1;
			p += n;
		} else {
			return -1;
		}
	}
	return -1;
}

/* =========================================================================
 * DNS query packet builder
 * ====================================================================== */

/*
 * dns_build_query — build a DNS query packet for name/qtype into buf.
 * Returns the packet length, or -1 if buf is too small.
 */
static int
dns_build_query(unsigned char *buf, size_t buflen,
                uint16_t id, uint16_t qtype, const char *name)
{
	if (buflen < DNS_HDR_SIZE + 4)
		return -1;

	memset(buf, 0, DNS_HDR_SIZE);
	hdr_put_u16(buf + 0, id);       /* ID                          */
	hdr_put_u16(buf + 2, 0x0100);   /* QR=0 OPCODE=QUERY RD=1     */
	hdr_put_u16(buf + 4, 1);        /* QDCOUNT = 1                 */
	/* ANCOUNT / NSCOUNT / ARCOUNT = 0 */

	int off = DNS_HDR_SIZE;
	int n   = dns_name_encode(buf + off, buflen - (size_t)off - 4, name);
	if (n < 0)
		return -1;
	off += n;

	if ((size_t)off + 4 > buflen)
		return -1;

	hdr_put_u16(buf + off,     qtype);        /* QTYPE  */
	hdr_put_u16(buf + off + 2, DNS_CLASS_IN); /* QCLASS */
	off += 4;

	/* EDNS0 OPT pseudo-RR (RFC 6891) — advertise larger UDP payload */
	if ((size_t)off + 11 > buflen)
		return -1;
	buf[off] = 0x00;                               /* NAME: root label   */
	hdr_put_u16(buf + off + 1, DNS_TYPE_OPT);      /* TYPE: OPT (41)     */
	hdr_put_u16(buf + off + 3, DNS_EDNS_PAYLOAD);  /* CLASS: payload sz  */
	memset(buf + off + 5, 0, 6);                   /* TTL(4)+RDLEN(2)=0  */
	off += 11;
	hdr_put_u16(buf + 10, 1);                      /* ARCOUNT = 1        */

	return off;
}

/* =========================================================================
 * resolv.conf parser
 * ====================================================================== */

static void
add_nameserver(const char *addr_str)
{
	struct addrinfo hints, *res;

	if (irc_nscount >= IRCD_MAXNS)
		return;

	memset(&hints, 0, sizeof hints);
	hints.ai_family   = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_flags    = AI_NUMERICHOST;

	if (getaddrinfo(addr_str, "53", &hints, &res) != 0 || res == NULL)
		return;
	if (res->ai_addrlen <= (socklen_t)sizeof irc_nsaddr_list[0]) {
		memcpy(&irc_nsaddr_list[irc_nscount], res->ai_addr, res->ai_addrlen);
		SET_SS_LEN(&irc_nsaddr_list[irc_nscount],
		           (unsigned int)res->ai_addrlen);
		if (res->ai_family == AF_INET)
			irc_v4nscount++;
		irc_nscount++;
	}
	freeaddrinfo(res);
}

static void
parse_resolv_conf(void)
{
	FILE *f = fopen("/etc/resolv.conf", "r");
	if (f == NULL) {
		add_nameserver("127.0.0.1");
		return;
	}

	char line[256];
	while (fgets(line, sizeof line, f)) {
		/* Strip newline */
		char *nl = strpbrk(line, "\r\n");
		if (nl) *nl = '\0';

		/* Skip leading whitespace and empty/comment lines */
		char *p = line;
		while (isspace((unsigned char)*p))
			p++;
		if (*p == '#' || *p == ';' || *p == '\0')
			continue;

		/* Keyword */
		char *kw = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (!*p)
			continue;
		*p++ = '\0';

		/* Value */
		while (isspace((unsigned char)*p))
			p++;
		char *val = p;
		char *ve  = val + strlen(val);
		while (ve > val && isspace((unsigned char)ve[-1]))
			ve--;
		*ve = '\0';

		if (op_strcasecmp(kw, "nameserver") == 0) {
			add_nameserver(val);
		} else if (op_strcasecmp(kw, "domain") == 0 ||
		           op_strcasecmp(kw, "search") == 0) {
			/* Take first word only; keep the first seen. */
			if (irc_domain[0] == '\0') {
				char *sp = val;
				while (*sp && !isspace((unsigned char)*sp))
					sp++;
				*sp = '\0';
				op_strlcpy(irc_domain, val, sizeof irc_domain);
			}
		}
	}
	fclose(f);

	if (irc_nscount == 0)
		add_nameserver("127.0.0.1");
}

/* =========================================================================
 * In-flight query tracking
 * ====================================================================== */

struct dns_req {
	op_dlink_node               node;
	uint16_t                    id;
	int                         type;       /* DNS_TYPE_* | DNS_FLAG_FCRDNS */
	int                         retries;
	time_t                      sent_at;
	int                         timeout;    /* current timeout in seconds */
	int                         last_ns;    /* index of last NS tried */
	char                        qname[IRCD_RES_HOSTLEN + 1];
	int                         cname_hops; /* depth of CNAME chain so far */
	struct op_sockaddr_storage  orig_addr;  /* PTR: original IP to verify */
	char                        hostname[IRCD_RES_HOSTLEN + 1]; /* PTR result */
	struct DNSQuery            *query;
};

static op_dlink_list        req_list = { NULL, NULL, 0 };
static int                  ns_failures[IRCD_MAXNS];
static op_fde_t            *res_fd       = NULL;
static int                  res_fd_family = AF_INET;
static struct ev_entry     *timeout_ev   = NULL;

/* =========================================================================
 * DNS over TLS — static state (shared between subsystem functions below)
 * ======================================================================= */
#ifdef HAVE_WOLFSSL

typedef enum {
	DOT_DISCONNECTED,
	DOT_CONNECTING,
	DOT_CONNECTED,
} dot_state_t;

static bool                       dot_active        = false;
static dot_state_t                dot_state         = DOT_DISCONNECTED;
static op_fde_t                  *dot_fd            = NULL;
static struct op_sockaddr_storage dot_sa;
static char                       dot_addr_str[HOSTIPLEN + 1];
static char                       dot_sni_str[256];
static uint16_t                   dot_port_num;

/* Well-known DoT resolver IP → SNI hostname mapping (RFC 7858 requires SNI). */
static const struct { const char *ip; const char *sni; } dot_sni_table[] = {
	{ "1.1.1.1",         "cloudflare-dns.com" },
	{ "1.0.0.1",         "cloudflare-dns.com" },
	{ "2606:4700:4700::1111", "cloudflare-dns.com" },
	{ "2606:4700:4700::1001", "cloudflare-dns.com" },
	{ "8.8.8.8",         "dns.google"         },
	{ "8.8.4.4",         "dns.google"         },
	{ "2001:4860:4860::8888", "dns.google"    },
	{ "2001:4860:4860::8844", "dns.google"    },
	{ "9.9.9.9",         "dns.quad9.net"      },
	{ "149.112.112.112", "dns.quad9.net"      },
	{ "208.67.222.222",  "doh.opendns.com"    },
	{ "208.67.220.220",  "doh.opendns.com"    },
	{ NULL, NULL }
};

/* Write buffer: framed DoT messages pending TLS flush */
#define DOT_WBUF_MAX  65536
static unsigned char dot_wbuf[DOT_WBUF_MAX];
static size_t        dot_wbuf_off = 0;   /* start of unwritten region */
static size_t        dot_wbuf_len = 0;   /* bytes yet to be written */

/* Read buffer: TCP stream reassembly (RFC 7858 length-prefixed frames) */
#define DOT_RBUF_MAX  65536
static unsigned char dot_rbuf[DOT_RBUF_MAX];
static size_t        dot_rbuf_len = 0;

/* Reconnect backoff */
#define DOT_RECONNECT_BASE   2
#define DOT_RECONNECT_MAX   60
#define DOT_CONNECT_TIMEOUT 10
static time_t              dot_reconnect_delay = DOT_RECONNECT_BASE;
static struct ev_entry    *dot_reconnect_ev    = NULL;

/* Forward declarations for the DoT subsystem */
static void dot_send_query(struct dns_req *req);
static void dot_connect(void *unused);
static void dot_disconnect(const char *reason);
static void dot_write_cb(op_fde_t *F, void *data);

#endif /* HAVE_WOLFSSL */

static struct dns_req *
find_req_by_id(uint16_t id)
{
	op_dlink_node *n;
	OP_DLINK_FOREACH(n, req_list.head) {
		struct dns_req *r = n->data;
		if (r->id == id)
			return r;
	}
	return NULL;
}

static uint16_t
next_query_id(void)
{
	uint16_t id;
	do {
		op_get_random(&id, sizeof id);
	} while (id == 0 || find_req_by_id(id));
	return id;
}

/* Forward declarations */
static void send_dns_query(struct dns_req *req);
static void res_read_reply(op_fde_t *F, void *data);

static struct dns_req *
make_req(struct DNSQuery *query, int type)
{
	struct dns_req *req = op_malloc(sizeof *req);
	memset(req, 0, sizeof *req);
	req->id      = next_query_id();
	req->type    = type;
	req->retries = DNS_MAX_RETRIES;
	req->sent_at = op_current_time();
	req->timeout = DNS_INITIAL_TIMEOUT;
	req->last_ns = -1;
	req->query   = query;
	op_dlinkAdd(req, &req->node, &req_list);
	return req;
}

static void
free_req(struct dns_req *req)
{
	op_dlinkDelete(&req->node, &req_list);
	op_free(req);
}

/* =========================================================================
 * Nameserver selection
 * ====================================================================== */

/*
 * choose_ns — pick a nameserver index to try, preferring healthy servers.
 * attempt is the send count (0 = first send).
 */
static int
choose_ns(int attempt)
{
	if (irc_nscount == 0)
		return -1;
	for (int i = 0; i < irc_nscount; i++) {
		int ns = (i + attempt) % irc_nscount;
		if (ns_failures[ns] == 0)
			return ns;
	}
	/* All servers have failures — just rotate */
	return attempt % irc_nscount;
}

static void
send_dns_query(struct dns_req *req)
{
#ifdef HAVE_WOLFSSL
	if (dot_active) {
		dot_send_query(req);
		return;
	}
#endif
	if (res_fd == NULL)
		return;   /* socket not yet created or failed to initialise */

	unsigned char buf[DNS_MAXPKT];
	uint16_t      qtype = (uint16_t)(req->type & ~DNS_FLAG_FCRDNS);

	int pktlen = dns_build_query(buf, sizeof buf, req->id, qtype, req->qname);
	if (pktlen < 0) {
		idebug("res: dns_build_query failed for %s", req->qname);
		return;
	}

	/* attempt = how many sends have been made already */
	int attempt    = DNS_MAX_RETRIES - req->retries;
	int ns         = choose_ns(attempt);
	if (ns < 0 || ns >= irc_nscount)
		return;

	/*
	 * The UDP socket was created for res_fd_family.  Scan forward from the
	 * chosen server to find one whose address family matches the socket; a
	 * sendto() to a mismatched family would fail with EAFNOSUPPORT.
	 */
	{
		int found = -1;
		for (int i = 0; i < irc_nscount; i++) {
			int candidate = (ns + i) % irc_nscount;
			if (GET_SS_FAMILY(&irc_nsaddr_list[candidate]) == res_fd_family) {
				found = candidate;
				break;
			}
		}
		if (found < 0)
			return;   /* no configured server matches this socket's family */
		ns = found;
	}

	const struct op_sockaddr_storage *sa = &irc_nsaddr_list[ns];
	ssize_t sent = sendto(op_get_fd(res_fd), buf, (size_t)pktlen, 0,
	                      (const struct sockaddr *)sa,
	                      (socklen_t)GET_SS_LEN(sa));
	if (sent == (ssize_t)pktlen)
		req->last_ns = ns;
}

/* =========================================================================
 * Response parser
 * ====================================================================== */

static void handle_req_done(struct dns_req *req, struct DNSReply *reply);
static void start_fcrdns_check(struct dns_req *ptr_req);

/*
 * process_answer — parse a DNS reply packet for req.
 * Returns 1 if the packet belonged to this req (processed), 0 if ignored.
 */
static int
process_answer(struct dns_req *req,
               const unsigned char *pkt, size_t pktlen)
{
	if (pktlen < DNS_HDR_SIZE)
		return 0;
	if (HDR_ID(pkt) != req->id)
		return 0;
	if (HDR_QR(pkt) != 1)
		return 0;   /* not a reply */
	if (HDR_OPCODE(pkt) != 0)
		return 0;   /* not a standard query response */
	if (HDR_QDCOUNT(pkt) != 1)
		return 0;   /* must echo exactly one question */

	int rcode = HDR_RCODE(pkt);

	if (rcode == DNS_RC_SERVFAIL || rcode == DNS_RC_NOTIMP ||
	    rcode == DNS_RC_REFUSED) {
		if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
			ns_failures[req->last_ns]++;
		/* timeout loop will retry */
		return 1;
	}
	if (HDR_TC(pkt))
		iwarn("res: truncated UDP reply for %s — consider enabling DoT", req->qname);

	if (rcode == DNS_RC_NXDOMAIN) {
		if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
			ns_failures[req->last_ns] /= 4;
		handle_req_done(req, NULL);
		return 1;
	}
	if (rcode != DNS_RC_NOERR || HDR_ANCOUNT(pkt) == 0) {
		handle_req_done(req, NULL);
		return 1;
	}

	/* Skip the single question entry (QDCOUNT validated == 1 above) */
	size_t off = DNS_HDR_SIZE;
	{
		int n = dns_name_skip(pkt, pktlen, off);
		if (n < 0)
			return 0;
		off += (size_t)n;
		if (off + 4 > pktlen)
			return 0;
		off += 4;   /* QTYPE + QCLASS */
	}

	/* Process answer RRs */
	uint16_t ancount = HDR_ANCOUNT(pkt);
	if (ancount > DNS_MAX_ANSWERS)
		ancount = DNS_MAX_ANSWERS;
	int      base_type = req->type & ~DNS_FLAG_FCRDNS;
	char     cname_target[IRCD_RES_HOSTLEN + 1];
	cname_target[0] = '\0';

	for (uint16_t ai = 0; ai < ancount; ai++) {
		int n = dns_name_skip(pkt, pktlen, off);
		if (n < 0)
			break;
		off += (size_t)n;

		/* TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) = 10 bytes */
		if (off + 10 > pktlen)
			break;

		uint16_t rrtype = hdr_u16(pkt + off);
		uint16_t rdlen  = hdr_u16(pkt + off + 8);
		off += 10;

		if (off + rdlen > pktlen)
			break;

		if (rrtype == DNS_TYPE_CNAME) {
			/* Record first target in case no final answer follows */
			if (cname_target[0] == '\0')
				dns_name_decode(pkt, pktlen, off,
				                cname_target, sizeof cname_target);
			off += rdlen;
			continue;
		}

		if (rrtype == DNS_TYPE_A && base_type == DNS_TYPE_A) {
			if (rdlen != 4) { off += rdlen; continue; }

			struct DNSReply reply;
			memset(&reply, 0, sizeof reply);
			struct sockaddr_in *v4 = (struct sockaddr_in *)&reply.addr;
			v4->sin_family = AF_INET;
			SET_SS_LEN(&reply.addr, sizeof *v4);
			memcpy(&v4->sin_addr, pkt + off, 4);

			if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
				ns_failures[req->last_ns] /= 4;
			handle_req_done(req, &reply);
			return 1;
		}

		if (rrtype == DNS_TYPE_AAAA && base_type == DNS_TYPE_AAAA) {
			if (rdlen != 16) { off += rdlen; continue; }

			struct DNSReply reply;
			memset(&reply, 0, sizeof reply);
			struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&reply.addr;
			v6->sin6_family = AF_INET6;
			SET_SS_LEN(&reply.addr, sizeof *v6);
			memcpy(&v6->sin6_addr, pkt + off, 16);

			if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
				ns_failures[req->last_ns] /= 4;
			handle_req_done(req, &reply);
			return 1;
		}

		if (rrtype == DNS_TYPE_PTR && base_type == DNS_TYPE_PTR) {
			char hostname[IRCD_RES_HOSTLEN + 1];
			int nc = dns_name_decode(pkt, pktlen, off,
			                        hostname, sizeof hostname);
			if (nc < 0 || hostname[0] == '\0') {
				off += rdlen;
				continue;
			}
			op_strlcpy(req->hostname, hostname, sizeof req->hostname);

			if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
				ns_failures[req->last_ns] /= 4;
			start_fcrdns_check(req);   /* req is consumed here */
			return 1;
		}

		off += rdlen;
	}

	/* CNAME-only response: re-issue query for the chain target */
	if (cname_target[0] != '\0') {
		if (req->cname_hops >= 8) {
			iwarn("res: CNAME chain too long for %s", req->qname);
			handle_req_done(req, NULL);
			return 1;
		}
		req->cname_hops++;
		req->id      = next_query_id();
		req->retries = DNS_MAX_RETRIES;
		req->sent_at = op_current_time();
		req->timeout = DNS_INITIAL_TIMEOUT;
		req->last_ns = -1;
		op_strlcpy(req->qname, cname_target, sizeof req->qname);
		send_dns_query(req);
		return 1;
	}

	/* No useful RR found — treat as NXDOMAIN */
	handle_req_done(req, NULL);
	return 1;
}

/*
 * start_fcrdns_check — after a PTR reply, start an A/AAAA forward lookup of
 * the resolved hostname to verify it maps back to the original IP.
 *
 * Ownership of ptr_req is transferred; it is freed here.
 */
static void
start_fcrdns_check(struct dns_req *ptr_req)
{
	int fwd_type = (GET_SS_FAMILY(&ptr_req->orig_addr) == AF_INET6)
	               ? DNS_TYPE_AAAA : DNS_TYPE_A;

	struct dns_req *fwd = make_req(ptr_req->query,
	                               fwd_type | DNS_FLAG_FCRDNS);
	op_strlcpy(fwd->qname,    ptr_req->hostname, sizeof fwd->qname);
	op_strlcpy(fwd->hostname, ptr_req->hostname, sizeof fwd->hostname);
	memcpy(&fwd->orig_addr, &ptr_req->orig_addr, sizeof fwd->orig_addr);

	free_req(ptr_req);
	send_dns_query(fwd);
}

/*
 * handle_req_done — deliver the final result to the DNSQuery callback and
 * release the request.
 *
 * For FCRDNS forward queries, reply->h_name is set to the stored hostname
 * so dns.c's handle_reverse_reply can compare reply->addr against the
 * original IP.
 *
 * reply may be NULL on failure / NXDOMAIN.
 */
static void
handle_req_done(struct dns_req *req, struct DNSReply *reply)
{
	if ((req->type & DNS_FLAG_FCRDNS) && reply != NULL)
		reply->h_name = req->hostname;

	(*req->query->callback)(req->query->ptr, reply);
	free_req(req);
}

/* =========================================================================
 * I/O callback
 * ====================================================================== */

static void
res_read_reply(op_fde_t *F, void *data)
{
	unsigned char                buf[DNS_HDR_SIZE + DNS_MAXPKT];
	struct op_sockaddr_storage   from;
	socklen_t                    fromlen = sizeof from;

	for (;;) {
		ssize_t rc = recvfrom(op_get_fd(F), buf, sizeof buf, 0,
		                      (struct sockaddr *)&from, &fromlen);
		if (rc <= 0)
			break;
		if ((size_t)rc <= DNS_HDR_SIZE)
			continue;

		/* Accept only replies from configured nameservers */
		bool trusted = false;
		for (int i = 0; i < irc_nscount && !trusted; i++) {
			const struct op_sockaddr_storage *ns = &irc_nsaddr_list[i];
			if (GET_SS_FAMILY(ns) != GET_SS_FAMILY(&from))
				continue;
			if (GET_SS_FAMILY(ns) == AF_INET) {
				const struct sockaddr_in *a =
				    (const struct sockaddr_in *)ns;
				const struct sockaddr_in *b =
				    (const struct sockaddr_in *)&from;
				trusted = (a->sin_addr.s_addr == b->sin_addr.s_addr
				           && a->sin_port == b->sin_port);
			} else {
				const struct sockaddr_in6 *a =
				    (const struct sockaddr_in6 *)ns;
				const struct sockaddr_in6 *b =
				    (const struct sockaddr_in6 *)&from;
				trusted = (memcmp(&a->sin6_addr, &b->sin6_addr,
				                  sizeof a->sin6_addr) == 0
				           && a->sin6_port == b->sin6_port);
			}
		}
		if (!trusted)
			continue;

		uint16_t id = HDR_ID(buf);
		struct dns_req *req = find_req_by_id(id);
		if (req == NULL)
			continue;   /* late or duplicate reply */

		process_answer(req, buf, (size_t)rc);
	}

	/* Re-arm */
	op_setselect(F, OP_SELECT_READ, res_read_reply, NULL);
	(void)data;
}

/* =========================================================================
 * Timeout / retry event
 * ====================================================================== */

static void
timeout_resolver(void *unused)
{
	time_t         now = op_current_time();
	op_dlink_node *n, *nt;

	OP_DLINK_FOREACH_SAFE(n, nt, req_list.head) {
		struct dns_req *req = n->data;

		if (now < req->sent_at + req->timeout)
			continue;

		if (req->last_ns >= 0 && req->last_ns < IRCD_MAXNS)
			ns_failures[req->last_ns]++;

		if (--req->retries <= 0) {
			(*req->query->callback)(req->query->ptr, NULL);
			free_req(req);
			continue;
		}

		/* Exponential backoff */
		req->timeout *= 2;
		req->sent_at  = now;
		send_dns_query(req);
	}
	(void)unused;
}

/* =========================================================================
 * Public API — init / restart
 * ====================================================================== */

static void
start_resolver(void)
{
	irc_nscount   = 0;
	irc_v4nscount = 0;
	irc_domain[0] = '\0';
	memset(ns_failures, 0, sizeof ns_failures);
	parse_resolv_conf();

	if (res_fd == NULL) {
		/*
		 * Select the socket address family based on irc_nscount (all
		 * configured nameservers, any address family) — not irc_v4nscount
		 * (IPv4 only).  This ensures an IPv6-only nameserver configuration
		 * creates an AF_INET6 socket rather than defaulting to AF_INET.
		 *
		 * Guard: irc_nsaddr_list[0] is only accessed when irc_nscount > 0,
		 * so this is safe even when irc_v4nscount == 0 (no IPv4 servers).
		 */
		int family = (irc_nscount > 0)
		             ? GET_SS_FAMILY(&irc_nsaddr_list[0])
		             : AF_INET;

		res_fd = op_socket(family, SOCK_DGRAM, 0,
		                   "DNS resolver socket");
		if (res_fd == NULL) {
			iwarn("res: could not create DNS UDP socket");
			return;
		}
		res_fd_family = family;
		op_setselect(res_fd, OP_SELECT_READ, res_read_reply, NULL);
		timeout_ev = op_event_add("dns_timeout", timeout_resolver,
		                          NULL, DNS_TIMER_INTERVAL);
	}
}

void
init_resolver(void)
{
	start_resolver();
}

void
restart_resolver(void)
{
#ifdef HAVE_WOLFSSL
	/* Tear down any live DoT connection; it will reconnect after restart. */
	if (dot_fd != NULL) {
		op_close(dot_fd);
		dot_fd = NULL;
	}
	dot_state    = DOT_DISCONNECTED;
	dot_wbuf_off = 0;
	dot_wbuf_len = 0;
	dot_rbuf_len = 0;
	if (dot_reconnect_ev != NULL) {
		op_event_delete(dot_reconnect_ev);
		dot_reconnect_ev = NULL;
	}
#endif

	/* Cancel all pending queries */
	op_dlink_node *n, *nt;
	OP_DLINK_FOREACH_SAFE(n, nt, req_list.head) {
		struct dns_req *req = n->data;
		(*req->query->callback)(req->query->ptr, NULL);
		free_req(req);
	}

	if (res_fd) {
		op_close(res_fd);
		res_fd = NULL;
	}
	if (timeout_ev) {
		op_event_delete(timeout_ev);
		timeout_ev = NULL;
	}

	start_resolver();

#ifdef HAVE_WOLFSSL
	/* Reconnect DoT if it was active before the restart. */
	if (dot_active)
		dot_connect(NULL);
#endif
}

/* =========================================================================
 * Public API — forward / reverse lookups
 * ====================================================================== */

void
gethost_byname_type(const char *name, struct DNSQuery *query, int type)
{
	s_assert(name != NULL);
	s_assert(query != NULL);

	struct dns_req *req = make_req(query, type);

	/* Qualify unqualified single-label names with the search domain */
	char fqdn[IRCD_RES_HOSTLEN + 1];
	op_strlcpy(fqdn, name, sizeof fqdn);
	if (irc_domain[0] && strchr(fqdn, '.') == NULL) {
		size_t nl = strlen(fqdn);
		if (nl + 1 + strlen(irc_domain) < sizeof fqdn) {
			fqdn[nl++] = '.';
			op_strlcpy(fqdn + nl, irc_domain, sizeof fqdn - nl);
		}
	}

	op_strlcpy(req->qname, fqdn, sizeof req->qname);
	send_dns_query(req);
}

void
gethost_byaddr(const struct op_sockaddr_storage *addr,
               struct DNSQuery *query)
{
	s_assert(addr != NULL);
	s_assert(query != NULL);

	struct dns_req *req = make_req(query, DNS_TYPE_PTR);
	memcpy(&req->orig_addr, addr, sizeof req->orig_addr);
	build_rdns(req->qname, sizeof req->qname, addr, NULL);
	send_dns_query(req);
}

/* =========================================================================
 * DNS over TLS (DoT, RFC 7858) — full TCP+TLS implementation
 *
 * Each DNS message is framed with a 2-byte big-endian length prefix before
 * being sent over a persistent TLS-over-TCP connection to port 853.
 *
 * Connection lifecycle:
 *   DOT_DISCONNECTED → dot_connect() → DOT_CONNECTING
 *   DOT_CONNECTING   → dot_connect_cb(OP_OK) → DOT_CONNECTED
 *   DOT_CONNECTED    → error/close → dot_disconnect() → DOT_DISCONNECTED
 *   DOT_DISCONNECTED → reconnect backoff → dot_connect() → ...
 *
 * Queries that arrive while connecting are stored in req_list (they are
 * already tracked there by make_req) and are flushed by dot_send_pending()
 * once the handshake completes.  The normal timeout/retry loop retries
 * them via send_dns_query() → dot_send_query() if they time out.
 * ======================================================================= */

#ifdef HAVE_WOLFSSL

/*
 * dot_compact_wbuf — shift unwritten data to the start of the write buffer.
 */
static void
dot_compact_wbuf(void)
{
	if (dot_wbuf_off > 0) {
		if (dot_wbuf_len > 0)
			memmove(dot_wbuf, dot_wbuf + dot_wbuf_off, dot_wbuf_len);
		dot_wbuf_off = 0;
	}
}

/*
 * dot_append_wbuf — append raw bytes to the write buffer.
 * Returns false if there is insufficient space.
 */
static bool
dot_append_wbuf(const unsigned char *data, size_t len)
{
	dot_compact_wbuf();
	if (dot_wbuf_len + len > DOT_WBUF_MAX)
		return false;
	memcpy(dot_wbuf + dot_wbuf_len, data, len);
	dot_wbuf_len += len;
	return true;
}

/*
 * dot_frame_query — prepend the RFC 7858 2-byte length header and append
 * the DNS packet to the write buffer.
 */
static bool
dot_frame_query(const unsigned char *pkt, int pktlen)
{
	if (pktlen <= 0 || pktlen > 0xFFFF)
		return false;
	unsigned char hdr[2] = {
		(unsigned char)(pktlen >> 8),
		(unsigned char)(pktlen & 0xFF)
	};
	return dot_append_wbuf(hdr, 2) && dot_append_wbuf(pkt, (size_t)pktlen);
}

/*
 * dot_flush_wbuf — attempt to drain the write buffer over the TLS connection.
 * Arms OP_SELECT_WRITE if the write would block so we'll be called again.
 */
static void
dot_flush_wbuf(void)
{
	while (dot_wbuf_len > 0) {
		ssize_t n = op_write(dot_fd,
		                     dot_wbuf + dot_wbuf_off,
		                     (int)dot_wbuf_len);
		if (n > 0) {
			dot_wbuf_off += (size_t)n;
			dot_wbuf_len -= (size_t)n;
		} else if (n == OP_RW_SSL_NEED_WRITE) {
			/* TLS write buffer full — re-arm write callback */
			op_setselect(dot_fd, OP_SELECT_WRITE, dot_write_cb, NULL);
			return;
		} else {
			/* OP_RW_IO_ERROR, OP_RW_SSL_ERROR, OP_RW_SSL_NEED_READ */
			dot_disconnect("write error");
			return;
		}
	}
	/* All data flushed — disarm write callback */
	op_setselect(dot_fd, OP_SELECT_WRITE, NULL, NULL);
	dot_compact_wbuf();
}

/*
 * dot_send_pending — (re)send all in-flight queries over the newly connected
 * DoT channel.  Called once the TLS handshake has completed.
 */
static void
dot_send_pending(void)
{
	op_dlink_node *node;
	OP_DLINK_FOREACH(node, req_list.head) {
		struct dns_req *req = node->data;
		unsigned char   buf[DNS_MAXPKT];
		uint16_t        qtype = (uint16_t)(req->type & ~DNS_FLAG_FCRDNS);
		int             n     = dns_build_query(buf, sizeof buf,
		                                        req->id, qtype, req->qname);
		if (n > 0)
			dot_frame_query(buf, n);
	}
	dot_flush_wbuf();
}

/*
 * dot_write_cb — I/O callback: TLS connection is writable.  Flush any
 * data that could not be written in a previous call.
 */
static void
dot_write_cb(op_fde_t *F, void *data)
{
	(void)F;
	(void)data;
	dot_flush_wbuf();
}

/*
 * dot_read_cb — I/O callback: TLS data is available.
 *
 * Reads into dot_rbuf, then extracts complete RFC 7858 frames (each
 * prefixed by a 2-byte big-endian length) and dispatches them to
 * process_answer().
 */
static void
dot_read_cb(op_fde_t *F, void *data)
{
	(void)data;

	/* Drain available TLS data into the read buffer */
	for (;;) {
		size_t  space = DOT_RBUF_MAX - dot_rbuf_len;
		if (space == 0) {
			dot_disconnect("read buffer overflow");
			return;
		}
		ssize_t n = op_read(F, dot_rbuf + dot_rbuf_len, (int)space);
		if (n > 0) {
			dot_rbuf_len += (size_t)n;
		} else if (n == 0) {
			dot_disconnect("server closed connection");
			return;
		} else if (n == OP_RW_SSL_NEED_READ || n == OP_RW_SSL_NEED_WRITE) {
			break;   /* would block — re-arm below */
		} else {
			dot_disconnect("read error");
			return;
		}
	}

	/* Extract complete DNS messages from the reassembly buffer */
	size_t off = 0;
	while (dot_rbuf_len - off >= 2) {
		uint16_t msglen = ((uint16_t)dot_rbuf[off] << 8)
		                | (uint16_t)dot_rbuf[off + 1];
		if (msglen == 0) {
			off += 2;
			continue;
		}
		if (dot_rbuf_len - off < (size_t)2 + msglen)
			break;   /* incomplete frame — wait for more data */

		const unsigned char *msg = dot_rbuf + off + 2;
		if (msglen >= DNS_HDR_SIZE) {
			uint16_t        id  = HDR_ID(msg);
			struct dns_req *req = find_req_by_id(id);
			if (req != NULL)
				process_answer(req, msg, msglen);
		}
		off += 2 + (size_t)msglen;

		/*
		 * process_answer() can call start_fcrdns_check() →
		 * send_dns_query() → dot_flush_wbuf(), and a write error
		 * inside dot_flush_wbuf() calls dot_disconnect() which
		 * zeroes dot_rbuf_len.  If we continued the loop with
		 * off > dot_rbuf_len the unsigned subtraction
		 * (dot_rbuf_len - off) would wrap to a huge value,
		 * bypassing the loop guard and reading garbage.
		 * Break out as soon as we detect the connection is gone.
		 */
		if (dot_fd == NULL)
			return;
	}

	/* Compact the read buffer */
	if (off > 0) {
		if (dot_rbuf_len > off)
			memmove(dot_rbuf, dot_rbuf + off, dot_rbuf_len - off);
		dot_rbuf_len -= off;
	}

	/* Re-arm the read callback */
	op_setselect(F, OP_SELECT_READ, dot_read_cb, NULL);
}

/*
 * dot_connect_cb — CNCB called when the TCP+TLS connection attempt finishes.
 */
static void
dot_connect_cb(op_fde_t *F, int status, void *data)
{
	(void)data;

	if (status != OP_OK) {
		ilog(L_MAIN, "DoT: connection to %s:%u failed: %s",
		     dot_addr_str, (unsigned)dot_port_num, op_errstr(status));
		dot_disconnect("connect failed");
		return;
	}

	ilog(L_MAIN, "DoT: connected to %s:%u via TLS", dot_addr_str,
	     (unsigned)dot_port_num);

	dot_fd    = F;
	dot_state = DOT_CONNECTED;
	dot_reconnect_delay = DOT_RECONNECT_BASE;   /* reset backoff on success */

	/* Arm read callback for incoming responses */
	op_setselect(dot_fd, OP_SELECT_READ, dot_read_cb, NULL);

	/* Send all queries that accumulated while we were connecting */
	dot_send_pending();
}

/*
 * dot_disconnect — tear down the DoT connection and schedule reconnection.
 *
 * In-flight queries remain on req_list.  The normal timeout loop will retry
 * them via send_dns_query() which will re-queue them on the next connection.
 */
static void
dot_disconnect(const char *reason)
{
	if (dot_fd != NULL) {
		op_close(dot_fd);
		dot_fd = NULL;
	}
	dot_state    = DOT_DISCONNECTED;
	dot_wbuf_off = 0;
	dot_wbuf_len = 0;
	dot_rbuf_len = 0;

	if (!dot_active)
		return;

	/*
	 * Only reconnect immediately if there are in-flight queries waiting.
	 * If req_list is empty the connection was idle when the server closed
	 * it (e.g. Cloudflare's ~10 s idle timeout).  Reconnecting into an
	 * empty send queue just creates an infinite idle-close loop.
	 * dot_send_query() will call dot_connect() whenever the next real
	 * DNS query arrives.
	 */
	if (req_list.head == NULL) {
		ilog(L_MAIN, "DoT: disconnected (%s) — idle, will reconnect on demand",
		     reason ? reason : "unknown");
		dot_reconnect_delay = DOT_RECONNECT_BASE;   /* reset for next real reconnect */
		return;
	}

	ilog(L_MAIN, "DoT: disconnected (%s), retrying in %lds",
	     reason ? reason : "unknown", (long)dot_reconnect_delay);

	if (dot_reconnect_ev != NULL) {
		op_event_delete(dot_reconnect_ev);
		dot_reconnect_ev = NULL;
	}
	dot_reconnect_ev = op_event_addonce("dot_reconnect", dot_connect,
	                                    NULL, dot_reconnect_delay);
	if (dot_reconnect_delay * 2 <= DOT_RECONNECT_MAX)
		dot_reconnect_delay *= 2;
	else
		dot_reconnect_delay = DOT_RECONNECT_MAX;
}

/*
 * dot_connect — open a TCP socket and start a TCP+TLS connection to the
 * configured DoT server.
 */
static void
dot_connect(void *unused)
{
	(void)unused;

	if (dot_reconnect_ev != NULL) {
		op_event_delete(dot_reconnect_ev);
		dot_reconnect_ev = NULL;
	}

	if (!dot_active)
		return;

	int family = GET_SS_FAMILY(&dot_sa);
	dot_fd = op_socket(family, SOCK_STREAM, 0, "DoT resolver");
	if (dot_fd == NULL) {
		iwarn("DoT: could not allocate TCP socket — will retry");
		dot_disconnect("socket allocation failed");
		return;
	}

	dot_state = DOT_CONNECTING;

	/*
	 * op_connect_tcp_ssl: (fde, dest, local_bind, callback, data, timeout, sni)
	 * local_bind = NULL → OS chooses source address.
	 * The callback (dot_connect_cb) is invoked with OP_OK on success.
	 * dot_sni_str is passed so wolfSSL can present the correct SNI extension,
	 * which is required by RFC 7858 §3.2 and enforced by public DoT resolvers.
	 */
	op_connect_tcp_ssl(dot_fd,
	                   (struct sockaddr *)&dot_sa,
	                   NULL,
	                   dot_connect_cb,
	                   NULL,
	                   DOT_CONNECT_TIMEOUT,
	                   dot_sni_str);
}

/*
 * dot_send_query — frame and transmit (or queue) a single DNS query via DoT.
 */
static void
dot_send_query(struct dns_req *req)
{
	unsigned char buf[DNS_MAXPKT];
	uint16_t      qtype  = (uint16_t)(req->type & ~DNS_FLAG_FCRDNS);
	int           pktlen = dns_build_query(buf, sizeof buf,
	                                       req->id, qtype, req->qname);
	if (pktlen < 0) {
		idebug("DoT: dns_build_query failed for '%s'", req->qname);
		return;
	}

	switch (dot_state) {
	case DOT_CONNECTED:
		/*
		 * Connection is live — frame the query and flush.
		 * If framing fails (buffer full) disconnect to force reconnect
		 * and retry; the query remains on req_list.
		 */
		if (!dot_frame_query(buf, pktlen)) {
			dot_disconnect("write buffer overflow");
			return;
		}
		dot_flush_wbuf();
		break;

	case DOT_DISCONNECTED:
		/*
		 * Not yet connected — start connecting.  The query stays on
		 * req_list and will be sent by dot_send_pending() once the
		 * TLS handshake completes.
		 */
		dot_connect(NULL);
		break;

	case DOT_CONNECTING:
		/*
		 * Connection already in progress — the query will be sent by
		 * dot_send_pending() when the handshake fires.
		 */
		break;
	}
}

/*
 * res_enable_dot — activate DoT mode.  All subsequent queries are routed
 * through a TLS-over-TCP connection to the specified server.
 *
 * Called from dns.c's configure_dot().
 */
void
res_enable_dot(const struct op_sockaddr_storage *sa,
               const char *addr_str, uint16_t port)
{
	/* If already enabled with same config, just ensure we're connected */
	if (dot_active
	    && dot_port_num == port
	    && strcmp(dot_addr_str, addr_str) == 0) {
		if (dot_state == DOT_DISCONNECTED)
			dot_connect(NULL);
		return;
	}

	/* Tear down any existing DoT connection before reconfiguring */
	if (dot_fd != NULL) {
		op_close(dot_fd);
		dot_fd = NULL;
	}
	if (dot_reconnect_ev != NULL) {
		op_event_delete(dot_reconnect_ev);
		dot_reconnect_ev = NULL;
	}
	dot_state           = DOT_DISCONNECTED;
	dot_wbuf_off        = 0;
	dot_wbuf_len        = 0;
	dot_rbuf_len        = 0;
	dot_reconnect_delay = DOT_RECONNECT_BASE;

	/* Store configuration */
	dot_active  = true;
	dot_port_num = port;
	op_strlcpy(dot_addr_str, addr_str, sizeof dot_addr_str);
	memcpy(&dot_sa, sa, sizeof dot_sa);

	/* Stamp the port into the stored sockaddr */
	if (GET_SS_FAMILY(&dot_sa) == AF_INET6)
		((struct sockaddr_in6 *)&dot_sa)->sin6_port = htons(port);
	else
		((struct sockaddr_in *)&dot_sa)->sin_port = htons(port);

	/* Derive TLS SNI hostname (RFC 7858 §3.2 / RFC 6066 §3).
	 * If addr_str is a hostname (contains a letter) use it directly.
	 * Otherwise look it up in the well-known resolver table. */
	dot_sni_str[0] = '\0';
	{
		bool is_hostname = false;
		for (const char *p = addr_str; *p; p++) {
			if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')) {
				is_hostname = true;
				break;
			}
		}
		if (is_hostname) {
			op_strlcpy(dot_sni_str, addr_str, sizeof dot_sni_str);
		} else {
			for (int i = 0; dot_sni_table[i].ip; i++) {
				if (strcmp(addr_str, dot_sni_table[i].ip) == 0) {
					op_strlcpy(dot_sni_str, dot_sni_table[i].sni,
					           sizeof dot_sni_str);
					break;
				}
			}
		}
	}

	ilog(L_MAIN, "DoT: enabled — %s:%u (RFC 7858 TCP+TLS, SNI: %s)",
	     addr_str, (unsigned)port, *dot_sni_str ? dot_sni_str : "(none)");

	dot_connect(NULL);
}

/*
 * res_disable_dot — deactivate DoT and revert to plain UDP resolution.
 * In-flight queries will time out normally; future queries use UDP.
 */
void
res_disable_dot(void)
{
	dot_active = false;

	if (dot_reconnect_ev != NULL) {
		op_event_delete(dot_reconnect_ev);
		dot_reconnect_ev = NULL;
	}
	if (dot_fd != NULL) {
		op_close(dot_fd);
		dot_fd = NULL;
	}
	dot_state    = DOT_DISCONNECTED;
	dot_wbuf_off = 0;
	dot_wbuf_len = 0;
	dot_rbuf_len = 0;

	ilog(L_MAIN, "DoT: disabled — reverted to UDP resolver");
}

#else /* !HAVE_WOLFSSL */

void
res_enable_dot(const struct op_sockaddr_storage *sa,
               const char *addr_str, uint16_t port)
{
	(void)sa; (void)addr_str; (void)port;
	iwarn("DoT: wolfSSL not compiled in — secure_dns ignored");
}

void
res_disable_dot(void)
{
	/* nothing — DoT was never active */
}

#endif /* HAVE_WOLFSSL */

void
build_rdns(char *buf, size_t size,
           const struct op_sockaddr_storage *addr, const char *suffix)
{
	const unsigned char *cp;

	if (GET_SS_FAMILY(addr) == AF_INET) {
		const struct sockaddr_in *v4 = (const struct sockaddr_in *)addr;
		cp = (const unsigned char *)&v4->sin_addr.s_addr;
		snprintf(buf, size, "%u.%u.%u.%u.%s",
		         (unsigned)cp[3], (unsigned)cp[2],
		         (unsigned)cp[1], (unsigned)cp[0],
		         suffix ? suffix : "in-addr.arpa");

	} else if (GET_SS_FAMILY(addr) == AF_INET6) {
		const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)addr;
		cp = (const unsigned char *)&v6->sin6_addr.s6_addr;
		snprintf(buf, size,
		    "%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x."
		    "%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%x.%s",
		    cp[15] & 0xf, cp[15] >> 4,  cp[14] & 0xf, cp[14] >> 4,
		    cp[13] & 0xf, cp[13] >> 4,  cp[12] & 0xf, cp[12] >> 4,
		    cp[11] & 0xf, cp[11] >> 4,  cp[10] & 0xf, cp[10] >> 4,
		    cp[9]  & 0xf, cp[9]  >> 4,  cp[8]  & 0xf, cp[8]  >> 4,
		    cp[7]  & 0xf, cp[7]  >> 4,  cp[6]  & 0xf, cp[6]  >> 4,
		    cp[5]  & 0xf, cp[5]  >> 4,  cp[4]  & 0xf, cp[4]  >> 4,
		    cp[3]  & 0xf, cp[3]  >> 4,  cp[2]  & 0xf, cp[2]  >> 4,
		    cp[1]  & 0xf, cp[1]  >> 4,  cp[0]  & 0xf, cp[0]  >> 4,
		    suffix ? suffix : "ip6.arpa");

	} else {
		if (size > 0) buf[0] = '\0';
	}
}
