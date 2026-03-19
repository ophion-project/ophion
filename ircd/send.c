/*
 * ophion: next-generation ircd.
 * send.c: Functions for sending messages.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 ircd-ratbox development team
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

#include "stdinc.h"
#include "send.h"
#include "channel.h"
#include "class.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_assert.h"
#include "s_serv.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "logger.h"
#include "hook.h"
#include "monitor.h"
#include "msgbuf.h"
#include "s_stats.h"
#include "zstd_link.h"
#include "msgpack_link.h"

/* -------------------------------------------------------------------------
 * Globals
 * ---------------------------------------------------------------------- */

unsigned long  current_serial   = 0UL;
struct Client *remote_rehash_oper_p = NULL;

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

static void send_queued_write(op_fde_t *F, void *data);

/*
 * client_caps_only - return the IRCv3 capability mask for a local client,
 * or 0 if the client is a server or not locally connected.
 */
static inline int
client_caps_only(const struct Client *c)
{
	return (IsClient(c) && c->localClient) ? c->localClient->caps : 0;
}

/*
 * send_linebuf - route linebuf to the local link that carries `to`.
 * If to->from is set the client is remote; send via its uplink instead.
 */
static inline int
send_linebuf(struct Client *to, buf_head_t *linebuf)
{
	struct Client *dest = to->from ? to->from : to;

	if(IsMe(dest)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Trying to send message to myself!");
		return 0;
	}

	if(!MyConnect(dest) || IsIOError(dest))
		return 0;

	size_t sendq_len = op_sendbuf_len(&dest->localClient->buf_sendq);
	if(sendq_len > (size_t)get_sendq(dest)) {
		if(IsServer(dest)) {
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
					       "Max SendQ limit exceeded for %s: %zu > %lu",
					       dest->name, sendq_len, get_sendq(dest));
			ilog(L_SERVER,
			     "Max SendQ limit exceeded for %s: %zu > %lu",
			     log_client_name(dest, SHOW_IP), sendq_len, get_sendq(dest));
		}
		dead_link(dest, 1);
		return -1;
	}

	if(op_sendbuf_write_linebuf(&dest->localClient->buf_sendq, linebuf) < 0) {
		dead_link(dest, 1);
		return -1;
	}

	dest->localClient->sendM++;
	me.localClient->sendM++;

	if(op_sendbuf_len(&dest->localClient->buf_sendq) > 0)
		send_queued(dest);

	return 0;
}

/*
 * send_linebuf_remote - send linebuf toward a (potentially remote) client,
 * resolving to its local uplink before queuing.
 */
static void
send_linebuf_remote(struct Client *to, struct Client *from, buf_head_t *linebuf)
{
	if(to->from)
		to = to->from;

	/* caller is responsible for verifying direction is not looped */
	send_linebuf(to, linebuf);
}

/* -------------------------------------------------------------------------
 * Queue management
 * ---------------------------------------------------------------------- */

/*
 * Maximum bytes drained from a single client's send queue per event-loop
 * tick.  Capping this prevents one client with a large backlog and a fast
 * socket from monopolising the I/O thread.  When the cap is reached we
 * re-arm POLLOUT so the remainder is sent on the next writable event.
 */
#define SEND_MAX_FLUSH_BYTES_PER_TICK (128 * 1024)

/* Returns nonzero if there is any output pending for this client — either in
 * the raw IRC send buffer or buffered at the transport encoding layer (zstd
 * compressed bytes or msgpack-encoded frames that were not written to the
 * socket on a previous call due to EAGAIN or a partial write).
 *
 * Must be used in place of bare op_sendbuf_len() checks whenever the result
 * drives the decision to register a write event, since transport-layer buffers
 * are invisible to op_sendbuf_len(). */
static int
client_output_pending(struct Client *to)
{
	struct LocalUser *lc = to->localClient;

	if(op_sendbuf_len(&lc->buf_sendq))
		return 1;
#ifdef HAVE_LIBZSTD
	if(lc->zstd_send_active && lc->zstd_pending > 0)
		return 1;
#endif
	if(lc->msgpack_send_active && lc->msgpack_send_pbuf != NULL)
		return 1;
	return 0;
}

/* Flush the outbound send queue for a locally connected client. */
void
send_queued(struct Client *to)
{
	op_fde_t *F = to->localClient->F;
	if(!F)
		return;

	if(IsIOError(to))
		return;

	/* already waiting for the write event to clear */
	if(IsFlush(to))
		return;

	if(!client_output_pending(to))
		return;

	/* Server-link sendq hard cap.  If a server's outbound queue exceeds
	 * server_max_sendq bytes, the link is stuck and we drop it rather than
	 * accumulating unbounded memory.  A warning is logged at
	 * server_sendq_warn_percent of the limit (each flush attempt while
	 * above the threshold; the event loop naturally rate-limits this). */
	if(IsServer(to) && ConfigFileEntry.server_max_sendq > 0)
	{
		size_t qlen = op_sendbuf_len(&to->localClient->buf_sendq);
		size_t max  = (size_t)ConfigFileEntry.server_max_sendq;

		if(qlen >= max)
		{
			ilog(L_SERVER,
			     "sendq hard cap exceeded for server %s "
			     "(%zu bytes queued, limit %zu) — dropping link",
			     to->name, qlen, max);
			dead_link(to, 0);
			return;
		}

		int warn_pct = ConfigFileEntry.server_sendq_warn_percent;
		if(warn_pct > 0 && qlen >= max * (size_t)warn_pct / 100)
		{
			ilog(L_SERVER,
			     "sendq warning for server %s: %zu/%zu bytes (%d%% of limit)",
			     to->name, qlen, max, (int)(qlen * 100 / max));
		}
	}

	int retlen;
	size_t flushed = 0;

#ifdef HAVE_LIBZSTD
	/* zstd-compressed server link: use the compression flush path. */
	if(to->localClient->zstd_send_active)
	{
		while((retlen = (int)zstd_send_queued(to)) > 0) {
			ClearFlush(to);

			uint32_t rb = (uint32_t)to->localClient->sendB + (uint32_t)retlen;
			to->localClient->sendK += rb >> 10;
			to->localClient->sendB  = (uint16_t)(rb & 0x03ff);
			uint32_t mb = (uint32_t)me.localClient->sendB + (uint32_t)retlen;
			me.localClient->sendK  += mb >> 10;
			me.localClient->sendB   = (uint16_t)(mb & 0x03ff);

			flushed += (size_t)retlen;
			if(flushed >= SEND_MAX_FLUSH_BYTES_PER_TICK)
				break;
		}
		goto flush_done;
	}
#endif

	/* msgpack-framed server link: encode each IRC line as a msgpack frame. */
	if(to->localClient->msgpack_send_active)
	{
		while((retlen = (int)msgpack_send_queued(to)) > 0) {
			ClearFlush(to);

			uint32_t rb = (uint32_t)to->localClient->sendB + (uint32_t)retlen;
			to->localClient->sendK += rb >> 10;
			to->localClient->sendB  = (uint16_t)(rb & 0x03ff);
			uint32_t mb = (uint32_t)me.localClient->sendB + (uint32_t)retlen;
			me.localClient->sendK  += mb >> 10;
			me.localClient->sendB   = (uint16_t)(mb & 0x03ff);

			flushed += (size_t)retlen;
			if(flushed >= SEND_MAX_FLUSH_BYTES_PER_TICK)
				break;
		}
		goto flush_done;
	}

	while((retlen = op_sendbuf_flush(&to->localClient->buf_sendq, F)) > 0) {
		ClearFlush(to);

		uint32_t rb = (uint32_t)to->localClient->sendB + (uint32_t)retlen;
		to->localClient->sendK += rb >> 10;
		to->localClient->sendB  = (uint16_t)(rb & 0x03ff);
		uint32_t mb = (uint32_t)me.localClient->sendB + (uint32_t)retlen;
		me.localClient->sendK  += mb >> 10;
		me.localClient->sendB   = (uint16_t)(mb & 0x03ff);

		flushed += (size_t)retlen;
		if(flushed >= SEND_MAX_FLUSH_BYTES_PER_TICK)
			break;
	}
flush_done:;

	/* Cap hit: queue still has data; re-arm POLLOUT for the next tick.
	 * Use client_output_pending() rather than bare op_sendbuf_len() so that
	 * a transport-layer partial write (zstd_pending / msgpack_send_pbuf) is
	 * counted even when the raw sendbuf has already been fully drained. */
	if(retlen > 0 && client_output_pending(to)) {
		ServerStats.is_sendq_cap++;
		SetFlush(to);
		op_setselect(to->localClient->F, OP_SELECT_WRITE,
			     send_queued_write, to);
		return;
	}

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno))) {
		dead_link(to, 0);
		return;
	}

	/* retlen < 0 && op_ignore_errno: EAGAIN/EWOULDBLOCK */
	ServerStats.is_sendq_eagain++;

	/* Must check transport-layer buffers (zstd_pending, msgpack_send_pbuf)
	 * in addition to the raw sendbuf: after a successful compress/encode
	 * pass the raw sendbuf may be empty while compressed/encoded bytes are
	 * still waiting to be written.  Without this check we would call
	 * ClearFlush and never re-arm the write event, leaving those bytes
	 * stranded until the link was torn down. */
	if(client_output_pending(to)) {
		SetFlush(to);
		op_setselect(to->localClient->F, OP_SELECT_WRITE,
			     send_queued_write, to);
	} else {
		ClearFlush(to);
	}
}

/* Resolve to the local uplink and flush, used after queuing bursts. */
void
send_pop_queue(struct Client *to)
{
	if(to->from != NULL)
		to = to->from;
	if(!MyConnect(to) || IsIOError(to))
		return;
	if(op_sendbuf_len(&to->localClient->buf_sendq) > 0)
		send_queued(to);
}

/* Write-ready callback: clear flush flag then re-enter send_queued. */
static void
send_queued_write(op_fde_t *F, void *data)
{
	(void)F;
	struct Client *to = data;
	ClearFlush(to);
	send_queued(to);
}

/* -------------------------------------------------------------------------
 * Line buffer builders
 *
 * These helpers populate a buf_head_t using op_strf_t chained formatting.
 * The "tags" variants inject IRCv3 message tags for capable clients; the
 * plain "msg" variants produce untagged output for server-to-server links.
 * ---------------------------------------------------------------------- */

/* Prepend IRCv3 tags then the message body into `linebuf`. */
static void
linebuf_put_tags(buf_head_t *linebuf, const struct MsgBuf *msgbuf,
		 const struct Client *target_p, op_strf_t *message)
{
	struct MsgBuf_str_data msgbuf_str_data = {
		.msgbuf = msgbuf,
		.caps   = client_caps_only(target_p),
	};
	op_strf_t strings = {
		.func      = msgbuf_unparse_linebuf_tags,
		.func_args = &msgbuf_str_data,
		.length    = TAGSLEN + 1,
		.next      = message,
	};

	message->length = DATALEN + 1;
	op_linebuf_put(linebuf, &strings);
}

/* linebuf_put_tags with a printf-style prefix prepended before `message`. */
static void
linebuf_put_tagsf(buf_head_t *linebuf, const struct MsgBuf *msgbuf,
		  const struct Client *target_p, const op_strf_t *message,
		  const char *format, ...)
{
	va_list va;
	op_strf_t strings = { .format = format, .format_args = &va, .next = message };

	va_start(va, format);
	linebuf_put_tags(linebuf, msgbuf, target_p, &strings);
	va_end(va);
}

/* Write a plain (untagged) message chain into `linebuf`. */
static void
linebuf_put_msg(buf_head_t *linebuf, op_strf_t *message)
{
	message->length = DATALEN + 1;
	op_linebuf_put(linebuf, message);
}

/* linebuf_put_msg with a printf-style prefix prepended before `message`. */
static void
linebuf_put_msgf(buf_head_t *linebuf, const op_strf_t *message,
		 const char *format, ...)
{
	va_list va;
	op_strf_t strings = { .format = format, .format_args = &va, .next = message };

	va_start(va, format);
	linebuf_put_msg(linebuf, &strings);
	va_end(va);
}

/* Initialise a MsgBuf with the server origin and invoke outbound-tag hooks. */
static void
build_msgbuf_tags(struct MsgBuf *msgbuf, struct Client *from)
{
	hook_data hdata = { .client = from, .arg1 = msgbuf };

	msgbuf_init(msgbuf);
	call_hook(h_outbound_msgbuf, &hdata);
}

/* -------------------------------------------------------------------------
 * IRCv3 labeled-response helper
 *
 * Inject a "label" tag into msgbuf when replying to the labeled client.
 * ---------------------------------------------------------------------- */

static inline void
maybe_inject_label(struct MsgBuf *msgbuf, const struct Client *dest_p,
		   const struct Client *target_p)
{
	if(g_labeled_response_client == NULL || g_labeled_response_label == NULL)
		return;
	if(dest_p != g_labeled_response_client)
		return;
	if(!IsCapable(target_p, CLICAP_LABELED_RESPONSE))
		return;

	msgbuf_append_tag(msgbuf, "label", g_labeled_response_label,
			  CLICAP_LABELED_RESPONSE);
	g_labeled_response_used = true;
}

/* -------------------------------------------------------------------------
 * One-to-one sends
 * ---------------------------------------------------------------------- */

/* Send a fully-formatted message to one client (tags added automatically). */
void
sendto_one(struct Client *target_p, const char *pattern, ...)
{
	if(target_p->from != NULL)
		target_p = target_p->from;

	if(IsIOError(target_p))
		return;

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);
	maybe_inject_label(&msgbuf, target_p, target_p);

	va_list args;
	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };

	op_linebuf_newbuf(&linebuf);
	va_start(args, pattern);
	linebuf_put_tags(&linebuf, &msgbuf, target_p, &strings);
	va_end(args);

	send_linebuf(target_p, &linebuf);
	op_linebuf_donebuf(&linebuf);
}

/* Send ":<source_id> <command> <target_id> <args>" to target_p's uplink. */
void
sendto_one_prefix(struct Client *target_p, struct Client *source_p,
		  const char *command, const char *pattern, ...)
{
	struct Client *dest_p = target_p->from;

	if(IsIOError(dest_p))
		return;

	if(IsMe(dest_p)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Trying to send to myself!");
		return;
	}

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);
	maybe_inject_label(&msgbuf, dest_p, target_p);

	va_list args;
	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };

	op_linebuf_newbuf(&linebuf);
	va_start(args, pattern);
	linebuf_put_tagsf(&linebuf, &msgbuf, target_p, &strings,
			  ":%s %s %s ",
			  get_id(source_p, target_p),
			  command,
			  get_id(target_p, target_p));
	va_end(args);

	send_linebuf(dest_p, &linebuf);
	op_linebuf_donebuf(&linebuf);
}

/* Send a NOTICE from the server to target_p. */
void
sendto_one_notice(struct Client *target_p, const char *pattern, ...)
{
	struct Client *dest_p = target_p->from;

	if(IsIOError(dest_p))
		return;

	if(IsMe(dest_p)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Trying to send to myself!");
		return;
	}

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);
	maybe_inject_label(&msgbuf, dest_p, target_p);

	va_list args;
	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	const char *to = get_id(target_p, target_p);

	op_linebuf_newbuf(&linebuf);
	va_start(args, pattern);
	linebuf_put_tagsf(&linebuf, &msgbuf, target_p, &strings,
			  ":%s NOTICE %s ",
			  get_id(&me, target_p),
			  *to != '\0' ? to : "*");
	va_end(args);

	send_linebuf(dest_p, &linebuf);
	op_linebuf_donebuf(&linebuf);
}

/* Send a numeric reply to target_p. */
void
sendto_one_numeric(struct Client *target_p, int numeric, const char *pattern, ...)
{
	struct Client *dest_p = target_p->from;

	if(IsIOError(dest_p))
		return;

	if(IsMe(dest_p)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Trying to send to myself!");
		return;
	}

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);
	maybe_inject_label(&msgbuf, dest_p, target_p);

	va_list args;
	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	const char *to = get_id(target_p, target_p);

	op_linebuf_newbuf(&linebuf);
	va_start(args, pattern);
	linebuf_put_tagsf(&linebuf, &msgbuf, target_p, &strings,
			  ":%s %03d %s ",
			  get_id(&me, target_p),
			  numeric,
			  *to != '\0' ? to : "*");
	va_end(args);

	send_linebuf(dest_p, &linebuf);
	op_linebuf_donebuf(&linebuf);
}

/* -------------------------------------------------------------------------
 * Server fanout
 * ---------------------------------------------------------------------- */

/*
 * sendto_server - fan a message out to all directly-linked servers.
 *
 * Skips:
 *   - the uplink of `one` (if non-NULL)
 *   - servers missing any capability listed in `caps`
 *   - servers that have any capability listed in `nocaps`
 */
void
sendto_server(struct Client *one, struct Channel *chptr,
	      unsigned long caps, unsigned long nocaps,
	      const char *format, ...)
{
	if(op_dlink_list_length(&serv_list) == 0)
		return;

	/* only relay to standard #channels */
	if(chptr != NULL && *chptr->chname != '#')
		return;

	va_list args;
	buf_head_t linebuf;
	op_strf_t strings = { .format = format, .format_args = &args, .next = NULL };

	op_linebuf_newbuf(&linebuf);
	va_start(args, format);
	linebuf_put_msg(&linebuf, &strings);
	va_end(args);

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, serv_list.head) {
		struct Client *target_p = ptr->data;

		if(one != NULL && target_p == one->from)
			continue;
		if(!IsCapable(target_p, caps))
			continue;
		if(!NotCapable(target_p, nocaps))
			continue;

		send_linebuf(target_p, &linebuf);
	}

	op_linebuf_donebuf(&linebuf);
}

/* -------------------------------------------------------------------------
 * Channel sends
 * ---------------------------------------------------------------------- */

/*
 * sendto_channel_flags - send a channel message to all matching members.
 *
 * For each member in chptr->members:
 *   - Remote source: skip members whose uplink is the incoming server (loop prevention).
 *   - Local source: always skip the sender in the main loop.  After the loop,
 *     if the sender negotiated echo-message a fresh per-client echo is built
 *     that includes any labeled-response label tag, so WeeChat / Glowing Bear
 *     can match the echo to the message the user sent.
 *
 * Local members get a per-capability tagged linebuf via msgbuf_cache.
 * Remote servers get a single shared TS6 linebuf, deduplicated via current_serial.
 */
void
sendto_channel_flags(struct Client *one, int type, struct Client *source_p,
		     struct Channel *chptr, const char *pattern, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, pattern);
	vsnprintf(buf, sizeof buf, pattern, args);
	va_end(args);

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = buf, .format_args = NULL, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	buf_head_t linebuf_remote;

	op_linebuf_newbuf(&linebuf_remote);
	linebuf_put_msgf(&linebuf_remote, NULL, ":%s %s", use_id(source_p), buf);

	msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
			   IsPerson(source_p) ? ":%1$s!%2$s@%3$s " : ":%1$s ",
			   source_p->name, source_p->username, source_p->host);

	current_serial++;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->members.head) {
		struct membership *msptr = ptr->data;
		struct Client *target_p = msptr->client_p;

		if(!MyClient(source_p)) {
			/* Remote source: avoid routing back to the incoming server. */
			if(IsIOError(target_p->from) || target_p->from == one)
				continue;
		} else if(target_p == one) {
			/* Local source: always skip the sender; echo is handled below. */
			continue;
		}

		if(type && (msptr->flags & type) == 0)
			continue;
		if(IsDeaf(target_p))
			continue;

		if(!MyClient(target_p)) {
			if(type && NotCapable(target_p->from, CAP_CHW))
				continue;
			if(target_p->from->serial != current_serial) {
				send_linebuf_remote(target_p, source_p, &linebuf_remote);
				target_p->from->serial = current_serial;
			}
		} else {
			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	op_linebuf_donebuf(&linebuf_remote);
	msgbuf_cache_free(&msgbuf_cache);

	/*
	 * echo-message: deliver a copy back to the originating local client.
	 *
	 * Build a fresh per-client linebuf (not from the shared msgbuf_cache)
	 * so that maybe_inject_label() can append the labeled-response label
	 * tag.  Without the label, WeeChat / Glowing Bear suppresses display
	 * of the echo while waiting for the labeled response that never arrives.
	 */
	if(MyClient(source_p) && IsCapable(source_p, CLICAP_ECHO_MESSAGE)) {
		struct MsgBuf echo_msgbuf;
		buf_head_t echo_linebuf;

		build_msgbuf_tags(&echo_msgbuf, source_p);
		maybe_inject_label(&echo_msgbuf, source_p, source_p);

		op_strf_t echo_body = { .format = buf, .format_args = NULL, .next = NULL };
		op_linebuf_newbuf(&echo_linebuf);
		linebuf_put_tagsf(&echo_linebuf, &echo_msgbuf, source_p, &echo_body,
				  IsPerson(source_p) ? ":%1$s!%2$s@%3$s " : ":%1$s ",
				  source_p->name, source_p->username, source_p->host);

		send_linebuf(source_p, &echo_linebuf);
		op_linebuf_donebuf(&echo_linebuf);
	}
}

/*
 * sendto_channel_opmod - send an op-moderated message to channel ops.
 *
 * Servers with CAP_EOPMOD receive ":<src> <cmd> =<chan> :<text>"; older
 * servers receive either the moderated command or a server NOTICE fallback.
 */
void
sendto_channel_opmod(struct Client *one, struct Client *source_p,
		     struct Channel *chptr, const char *command,
		     const char *text)
{
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = text, .format_args = NULL, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	buf_head_t op_linebuf_old;
	buf_head_t op_linebuf_new;

	op_linebuf_newbuf(&op_linebuf_old);
	op_linebuf_newbuf(&op_linebuf_new);

	const char *statusmsg_prefix = ConfigChannel.opmod_send_statusmsg ? "@" : "";

	if(IsServer(source_p)) {
		msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
				   ":%s %s %s%s :",
				   source_p->name, command,
				   statusmsg_prefix, chptr->chname);
	} else {
		msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
				   ":%s!%s@%s %s %s%s :",
				   source_p->name, source_p->username,
				   source_p->host, command,
				   statusmsg_prefix, chptr->chname);
	}

	if(chptr->mode.mode & MODE_MODERATED) {
		linebuf_put_msgf(&op_linebuf_old, &strings,
				 ":%s %s %s%s :",
				 use_id(source_p), command,
				 statusmsg_prefix, chptr->chname);
	} else {
		linebuf_put_msgf(&op_linebuf_old, &strings,
				 ":%s NOTICE @%s :<%s:%s> ",
				 use_id(source_p->servptr), chptr->chname,
				 source_p->name, chptr->chname);
	}

	linebuf_put_msgf(&op_linebuf_new, &strings,
			 ":%s %s =%s :",
			 use_id(source_p), command, chptr->chname);

	current_serial++;

	/*
	 * Local ops: iterate ops_hot[] — only members with CHFL_CHANOP or
	 * CHFL_OWNER are in it, so no per-member flag check.  Sequential
	 * array access is cache-friendly and branch-free.
	 */
	for(uint32_t i = 0; i < chptr->ops_count; i++) {
		struct Client *target_p = chptr->ops_hot[i].client_p;

		if(MyClient(source_p) && target_p == one)
			continue;
		if(IsIOError(target_p) || IsDeaf(target_p))
			continue;

		send_linebuf(target_p,
			     msgbuf_cache_get(&msgbuf_cache,
					      client_caps_only(target_p)));
	}

	/*
	 * Remote ops: still need to scan chptr->members to reach all
	 * remote servers; skip locals (already handled above) and non-ops.
	 */
	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->members.head) {
		struct membership *msptr    = ptr->data;
		struct Client     *target_p = msptr->client_p;

		if(MyClient(target_p))
			continue;
		if(!MyClient(source_p) && (IsIOError(target_p->from) || target_p->from == one))
			continue;
		if((msptr->flags & CHFL_CHANOP) == 0)
			continue;
		if(IsDeaf(target_p))
			continue;
		if(NotCapable(target_p->from, CAP_CHW))
			continue;

		if(target_p->from->serial != current_serial) {
			if(IsCapable(target_p->from, CAP_EOPMOD))
				send_linebuf_remote(target_p, source_p, &op_linebuf_new);
			else
				send_linebuf_remote(target_p, source_p, &op_linebuf_old);

			target_p->from->serial = current_serial;
		}
	}

	/* echo-message: deliver a copy back to the originator */
	if(MyClient(source_p) && IsCapable(source_p, CLICAP_ECHO_MESSAGE)) {
		struct Client *target_p = one;
		struct MsgBuf echo_msgbuf;
		buf_head_t echo_linebuf;

		build_msgbuf_tags(&echo_msgbuf, source_p);
		maybe_inject_label(&echo_msgbuf, target_p, target_p);

		/* Echo fires only for local persons (MyClient && IsPerson guard above). */
		op_strf_t echo_strings = { .format = text, .format_args = NULL, .next = NULL };
		op_linebuf_newbuf(&echo_linebuf);
		linebuf_put_tagsf(&echo_linebuf, &echo_msgbuf, target_p, &echo_strings,
				  ":%s!%s@%s %s %s%s :",
				  source_p->name, source_p->username, source_p->host,
				  command, statusmsg_prefix, chptr->chname);

		send_linebuf(target_p, &echo_linebuf);
		op_linebuf_donebuf(&echo_linebuf);
	}

	op_linebuf_donebuf(&op_linebuf_old);
	op_linebuf_donebuf(&op_linebuf_new);
	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Local channel sends
 * ---------------------------------------------------------------------- */

/*
 * _sendto_channel_local - shared implementation for the local channel senders.
 *
 * When type == ALL_MEMBERS (0): iterates the flat local_hot[] array for
 * cache-prefetchable sequential access — same as before, no type check needed
 * (if(type && ...) with type=0 is always false, so the check is gone).
 *
 * When type != 0 (ONLY_CHANOPS or ONLY_CHANOPSVOICED): selects the matching
 * privilege bucket and iterates ONLY the eligible members — O(K) where K is
 * the number of matching members, not O(N) over all local members.  Zero
 * per-member privilege checks in the hot path.
 *
 * priv != NULL: rare path (hidden-mode announcements only); the privilege
 * check is kept for correctness and does not affect the common case.
 */
static void
_sendto_channel_local(struct Client *source_p, int type, const char *priv,
		      struct Channel *chptr, const char *pattern, va_list *args)
{
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = pattern, .format_args = args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);

	if(type == ALL_MEMBERS) {
		/*
		 * ALL_MEMBERS: use the flat hot-member array for sequential
		 * (cache-prefetchable) access.  No type check required — every
		 * local member is an eligible recipient.
		 */
		const uint32_t n = chptr->local_count;
		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = chptr->local_hot[i].client_p;

			if(IsIOError(target_p))
				continue;
			if(priv != NULL && !HasPrivilege(target_p, priv))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	} else {
		/*
		 * Type-filtered send: select the matching flat hot array and
		 * iterate it sequentially — same cache-friendly pattern as
		 * local_hot[] above, with no per-member privilege check.
		 *
		 *   ONLY_CAN_TALK (0x0080)
		 *     → talk_hot[]   (speakers given current +m state)
		 *   ONLY_CHANOPSVOICED (CHFL_CHANOP|CHFL_OWNER|CHFL_VOICE)
		 *     → voice_hot[]  (ops and voiced members)
		 *   ONLY_CHANOPS (CHFL_CHANOP|CHFL_OWNER)
		 *     → ops_hot[]    (ops only)
		 */
		membership_hot_t *arr;
		uint32_t n;
		if(type & ONLY_CAN_TALK)
			{ arr = chptr->talk_hot;  n = chptr->talk_count;  }
		else if(type & CHFL_VOICE)
			{ arr = chptr->voice_hot; n = chptr->voice_count; }
		else
			{ arr = chptr->ops_hot;   n = chptr->ops_count;   }

		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = arr[i].client_p;

			if(IsIOError(target_p))
				continue;
			if(priv != NULL && !HasPrivilege(target_p, priv))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* Send to local members with `type` membership flags and `priv` privilege. */
void
sendto_channel_local_priv(struct Client *source_p, int type, const char *priv,
			  struct Channel *chptr, const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_channel_local(source_p, type, priv, chptr, pattern, &args);
	va_end(args);
}

/* Send to local members with `type` membership flags. */
void
sendto_channel_local(struct Client *source_p, int type,
		     struct Channel *chptr, const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_channel_local(source_p, type, NULL, chptr, pattern, &args);
	va_end(args);
}

/*
 * _sendto_channel_local_with_capability_butone - cap-filtered local send.
 *
 * The capability filter (caps/negcaps) is a per-client IRCv3 negotiation
 * state that cannot be pre-bucketed, so it must be checked per member.
 *
 * The type filter IS pre-bucketed: we select the matching privilege bucket
 * first, then check caps only on those K members rather than all N locals.
 * For ALL_MEMBERS this defaults to the flat local_hot[] array.
 */
static void
_sendto_channel_local_with_capability_butone(struct Client *source_p, struct Client *one,
					     int type, int caps, int negcaps,
					     struct Channel *chptr,
					     const char *pattern, va_list *args)
{
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = pattern, .format_args = args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);

	if(type == ALL_MEMBERS) {
		const uint32_t n = chptr->local_count;
		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = chptr->local_hot[i].client_p;

			if(target_p == one)
				continue;
			if(IsIOError(target_p) ||
			   !IsCapable(target_p, caps) ||
			   !NotCapable(target_p, negcaps))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	} else {
		membership_hot_t *arr;
		uint32_t n;
		if(type & ONLY_CAN_TALK)
			{ arr = chptr->talk_hot;  n = chptr->talk_count;  }
		else if(type & CHFL_VOICE)
			{ arr = chptr->voice_hot; n = chptr->voice_count; }
		else
			{ arr = chptr->ops_hot;   n = chptr->ops_count;   }

		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = arr[i].client_p;

			if(target_p == one)
				continue;
			if(IsIOError(target_p) ||
			   !IsCapable(target_p, caps) ||
			   !NotCapable(target_p, negcaps))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* Send to local members with type flags and required/forbidden caps. */
void
sendto_channel_local_with_capability(struct Client *source_p, int type,
				     int caps, int negcaps,
				     struct Channel *chptr,
				     const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_channel_local_with_capability_butone(source_p, NULL, type,
						     caps, negcaps, chptr,
						     pattern, &args);
	va_end(args);
}

/* As above, but skip `one`. */
void
sendto_channel_local_with_capability_butone(struct Client *one, int type,
					    int caps, int negcaps,
					    struct Channel *chptr,
					    const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_channel_local_with_capability_butone(one, one, type,
						     caps, negcaps, chptr,
						     pattern, &args);
	va_end(args);
}

/* Send to all local channel members with `type` flags, skipping `one`.
 *
 * ALL_MEMBERS: flat local_hot[] for cache-friendly sequential access.
 * Type-filtered: iterate the pre-sorted privilege bucket (O(K) not O(N)).
 */
void
sendto_channel_local_butone(struct Client *one, int type,
			    struct Channel *chptr, const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, one);

	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;

	va_start(args, pattern);
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);
	va_end(args);

	if(type == ALL_MEMBERS) {
		const uint32_t n = chptr->local_count;
		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = chptr->local_hot[i].client_p;

			if(target_p == one || IsIOError(target_p))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	} else {
		membership_hot_t *arr;
		uint32_t n;
		if(type & ONLY_CAN_TALK)
			{ arr = chptr->talk_hot;  n = chptr->talk_count;  }
		else if(type & CHFL_VOICE)
			{ arr = chptr->voice_hot; n = chptr->voice_count; }
		else
			{ arr = chptr->ops_hot;   n = chptr->ops_count;   }

		for(uint32_t i = 0; i < n; i++) {
			struct Client *target_p = arr[i].client_p;

			if(target_p == one || IsIOError(target_p))
				continue;

			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Common-channel sends
 * ---------------------------------------------------------------------- */

/*
 * _sendto_common_channels_local - walk every channel `user` is in and send
 * to each unique local member that passes the cap filter.
 *
 * exclude_self=true: stamp user's serial before iterating so they are
 *   skipped (used by sendto_common_channels_local_butone).
 * exclude_self=false: if user was not reached via any shared channel (e.g.
 *   nick-change with no common channels), send directly to them afterwards.
 */
static void
_sendto_common_channels_local(struct Client *user, int cap, int negcap,
			      bool exclude_self,
			      const char *pattern, va_list *args)
{
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, user);

	op_strf_t strings = { .format = pattern, .format_args = args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);

	++current_serial;
	if(exclude_self)
		user->serial = current_serial;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, user->user->channel.head) {
		struct membership *mscptr = ptr->data;
		struct Channel *chptr = mscptr->chptr;

		op_dlink_node *uptr, *next_uptr;
		OP_DLINK_FOREACH_SAFE(uptr, next_uptr, chptr->locmembers.head) {
			struct membership *msptr = uptr->data;
			struct Client *target_p = msptr->client_p;

			if(IsIOError(target_p) ||
			   target_p->serial == current_serial ||
			   !IsCapable(target_p, cap) ||
			   !NotCapable(target_p, negcap))
				continue;

			target_p->serial = current_serial;
			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	/* Deliver to `user` if they were never reached through a shared channel. */
	if(!exclude_self && MyConnect(user) &&
	   user->serial != current_serial &&
	   IsCapable(user, cap) && NotCapable(user, negcap)) {
		send_linebuf(user,
			     msgbuf_cache_get(&msgbuf_cache, client_caps_only(user)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* Send to all local clients sharing a channel with `user`, including user. */
void
sendto_common_channels_local(struct Client *user, int cap, int negcap,
			     const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_common_channels_local(user, cap, negcap, false, pattern, &args);
	va_end(args);
}

/* As above, but skip `user` themselves. */
void
sendto_common_channels_local_butone(struct Client *user, int cap, int negcap,
				    const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_common_channels_local(user, cap, negcap, true, pattern, &args);
	va_end(args);
}

/* -------------------------------------------------------------------------
 * Mask-based sends
 * ---------------------------------------------------------------------- */

/*
 * sendto_match_butone - send to clients/servers matching a host or server mask.
 *
 * what=MATCH_HOST: send to local clients whose host matches `mask`.
 * what=MATCH_SERVER: send to all local clients if our name matches `mask`,
 *   then propagate to every linked server except `one`.
 */
void
sendto_match_butone(struct Client *one, struct Client *source_p,
		    const char *mask, int what, const char *pattern, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, pattern);
	vsnprintf(buf, sizeof buf, pattern, args);
	va_end(args);

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = buf, .format_args = NULL, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;
	buf_head_t op_linebuf_remote;

	op_linebuf_newbuf(&op_linebuf_remote);

	msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
			   IsServer(source_p) ? ":%s " : ":%s!%s@%s ",
			   source_p->name, source_p->username, source_p->host);
	linebuf_put_msgf(&op_linebuf_remote, &strings, ":%s ", use_id(source_p));

	op_dlink_node *ptr, *next_ptr;
	if(what == MATCH_HOST) {
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head) {
			struct Client *target_p = ptr->data;
			if(match(mask, target_p->host))
				send_linebuf(target_p,
					     msgbuf_cache_get(&msgbuf_cache,
							      client_caps_only(target_p)));
		}
	} else if(match(mask, me.name)) {
		/* MATCH_SERVER and our name matches: send to all local clients */
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head) {
			struct Client *target_p = ptr->data;
			send_linebuf(target_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(target_p)));
		}
	}

	/* propagate to all servers except `one` */
	OP_DLINK_FOREACH(ptr, serv_list.head) {
		struct Client *target_p = ptr->data;
		if(target_p == one)
			continue;
		send_linebuf_remote(target_p, source_p, &op_linebuf_remote);
	}

	msgbuf_cache_free(&msgbuf_cache);
	op_linebuf_donebuf(&op_linebuf_remote);
}

/*
 * sendto_match_servs - send to all servers whose name matches `mask`,
 * provided they have `cap` and lack `nocap`.  Deduplicates via current_serial.
 */
void
sendto_match_servs(struct Client *source_p, const char *mask,
		   int cap, int nocap, const char *pattern, ...)
{
	if(EmptyString(mask))
		return;

	char buf[BUFSIZE];
	va_list args;

	va_start(args, pattern);
	vsnprintf(buf, sizeof buf, pattern, args);
	va_end(args);

	op_strf_t strings = { .format = buf, .format_args = NULL, .next = NULL };
	buf_head_t op_linebuf_id;

	op_linebuf_newbuf(&op_linebuf_id);
	linebuf_put_msgf(&op_linebuf_id, &strings, ":%s ", use_id(source_p));

	current_serial++;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, global_serv_list.head) {
		struct Client *target_p = ptr->data;

		if(IsMe(target_p) || target_p->from == source_p->from)
			continue;
		if(target_p->from->serial == current_serial)
			continue;

		if(match(mask, target_p->name)) {
			/* stamp first so later entries via the same uplink are skipped */
			target_p->from->serial = current_serial;

			if(cap && !IsCapable(target_p->from, cap))
				continue;
			if(nocap && !NotCapable(target_p->from, nocap))
				continue;

			send_linebuf(target_p->from, &op_linebuf_id);
		}
	}

	op_linebuf_donebuf(&op_linebuf_id);
}

/* Send to all local clients that have `cap`. */
void
sendto_local_clients_with_capability(int cap, const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);

	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;

	va_start(args, pattern);
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);
	va_end(args);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, lclient_list.head) {
		struct Client *target_p = ptr->data;

		if(IsIOError(target_p) || !IsCapable(target_p, cap))
			continue;

		send_linebuf(target_p,
			     msgbuf_cache_get(&msgbuf_cache,
					      client_caps_only(target_p)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Monitor
 * ---------------------------------------------------------------------- */

/* Send to all local users watching `monptr`. */
void
sendto_monitor(struct Client *source_p, struct monitor *monptr,
	       const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;

	va_start(args, pattern);
	msgbuf_cache_init(&msgbuf_cache, &msgbuf, &strings);
	va_end(args);

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, monptr->users.head) {
		struct Client *target_p = ptr->data;

		if(IsIOError(target_p))
			continue;

		send_linebuf(target_p,
			     msgbuf_cache_get(&msgbuf_cache,
					      client_caps_only(target_p)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Anywhere sends
 * ---------------------------------------------------------------------- */

/*
 * _sendto_anywhere - route a message to `dest_p` regardless of locality.
 *
 * For local destinations: builds a full client prefix with tags.
 * For remote destinations: uses TS6 UIDs and forwards via the uplink.
 */
static void
_sendto_anywhere(struct Client *dest_p, struct Client *target_p,
		 struct Client *source_p, const char *command,
		 const char *pattern, va_list *args)
{
	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = args, .next = NULL };

	op_linebuf_newbuf(&linebuf);

	if(MyClient(dest_p)) {
		if(IsServer(source_p)) {
			linebuf_put_msgf(&linebuf, &strings,
					 ":%s %s %s ",
					 source_p->name, command, target_p->name);
		} else {
			struct MsgBuf msgbuf;
			build_msgbuf_tags(&msgbuf, source_p);
			maybe_inject_label(&msgbuf, dest_p, dest_p);
			linebuf_put_tagsf(&linebuf, &msgbuf, dest_p, &strings,
					  IsPerson(source_p)
					  ? ":%1$s!%4$s@%5$s %2$s %3$s "
					  : ":%1$s %2$s %3$s ",
					  source_p->name, command, target_p->name,
					  source_p->username, source_p->host);
		}
		send_linebuf(dest_p, &linebuf);
	} else {
		linebuf_put_msgf(&linebuf, &strings,
				 ":%s %s %s ",
				 get_id(source_p, target_p),
				 command,
				 get_id(target_p, target_p));
		send_linebuf_remote(dest_p, source_p, &linebuf);
	}

	op_linebuf_donebuf(&linebuf);
}

/* Send to `target_p` from `source_p` with correct prefix, local or remote. */
void
sendto_anywhere(struct Client *target_p, struct Client *source_p,
		const char *command, const char *pattern, ...)
{
	va_list args;
	va_start(args, pattern);
	_sendto_anywhere(target_p, target_p, source_p, command, pattern, &args);
	va_end(args);
}

/* Send an echo back to `source_p`, labelled as though sent to `target_p`. */
void
sendto_anywhere_echo(struct Client *target_p, struct Client *source_p,
		     const char *command, const char *pattern, ...)
{
	s_assert(MyClient(source_p));
	s_assert(!IsServer(source_p));

	va_list args;
	va_start(args, pattern);
	_sendto_anywhere(source_p, target_p, source_p, command, pattern, &args);
	va_end(args);
}

/* -------------------------------------------------------------------------
 * Oper notices
 * ---------------------------------------------------------------------- */

/*
 * sendto_realops_snomask - deliver a server notice to opers with `flags` set.
 *
 * level selects which opers receive the message:
 *   L_ALL:   all opers (but admins are skipped when L_OPER, non-admins when L_ADMIN)
 *   L_OPER:  non-admin opers only
 *   L_ADMIN: admin opers only
 * OR L_NETWIDE to additionally propagate via ENCAP SNOTE.
 */
void
sendto_realops_snomask(int flags, int level, const char *pattern, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, pattern);
	vsnprintf(buf, sizeof buf, pattern, args);
	va_end(args);

	/* Route through the snotice hook so EVENT SNOMASK subscribers
	 * receive every server notice without per-call-site changes. */
	{
		const char *snobuf = construct_snobuf(flags);
		hook_data_snotice hsndata = {
			.flags     = flags,
			.level     = level & ~L_NETWIDE,
			.snoletter = (snobuf[0] == '+' && snobuf[1] != '\0')
			             ? snobuf[1] : '\0',
			.text      = buf
		};
		call_hook(h_snotice, &hsndata);
	}

	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);

	struct MsgBuf_cache msgbuf_cache;
	msgbuf_cache_initf(&msgbuf_cache, &msgbuf, NULL,
			   ":%s NOTICE * :*** Notice -- %s", me.name, buf);

	if((level & L_NETWIDE) && ConfigFileEntry.global_snotices) {
		const char *snobuf = construct_snobuf(flags);
		if(snobuf[1] != '\0')
			sendto_server(NULL, NULL, CAP_ENCAP | CAP_TS6, NOCAPS,
				      ":%s ENCAP * SNOTE %c :%s",
				      me.id, snobuf[1], buf);
	} else if(remote_rehash_oper_p != NULL) {
		sendto_one_notice(remote_rehash_oper_p, ":*** Notice -- %s", buf);
	}

	level &= ~L_NETWIDE;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, local_oper_list.head) {
		struct Client *client_p = ptr->data;

		if((level == L_ADMIN && !IsOperAdmin(client_p)) ||
		   (level == L_OPER  &&  IsOperAdmin(client_p)))
			continue;

		if(client_p->snomask & flags)
			send_linebuf(client_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(client_p)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* Like sendto_realops_snomask but uses `source_p`'s name in the prefix. */
void
sendto_realops_snomask_from(int flags, int level, struct Client *source_p,
			    const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);

	/* Format the text once so we can fire the snotice hook. */
	char snobuf_text[BUFSIZE];
	{
		va_list args_copy;
		va_start(args_copy, pattern);
		vsnprintf(snobuf_text, sizeof(snobuf_text), pattern, args_copy);
		va_end(args_copy);

		const char *snob = construct_snobuf(flags);
		hook_data_snotice hsndata = {
			.flags     = flags,
			.level     = level & ~L_NETWIDE,
			.snoletter = (snob[0] == '+' && snob[1] != '\0')
			             ? snob[1] : '\0',
			.text      = snobuf_text
		};
		call_hook(h_snotice, &hsndata);
	}

	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;

	va_start(args, pattern);
	msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
			   ":%s NOTICE * :*** Notice -- ", source_p->name);
	va_end(args);

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, local_oper_list.head) {
		struct Client *client_p = ptr->data;

		if((level == L_ADMIN && !IsOperAdmin(client_p)) ||
		   (level == L_OPER  &&  IsOperAdmin(client_p)))
			continue;

		if(client_p->snomask & flags)
			send_linebuf(client_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(client_p)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Wallops
 * ---------------------------------------------------------------------- */

/*
 * sendto_wallops_flags - send a WALLOPS to all local users/opers with `flags`.
 *
 * When source is a person and flags==UMODE_WALLOP the recipient list is the
 * full local client list; otherwise only local_oper_list is used.
 */
void
sendto_wallops_flags(int flags, struct Client *source_p, const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, source_p);

	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };
	struct MsgBuf_cache msgbuf_cache;

	va_start(args, pattern);
	if(IsPerson(source_p)) {
		msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
				   ":%s!%s@%s WALLOPS :",
				   source_p->name,
				   source_p->username,
				   source_p->host);
	} else {
		msgbuf_cache_initf(&msgbuf_cache, &msgbuf, &strings,
				   ":%s WALLOPS :", source_p->name);
	}
	va_end(args);

	op_dlink_list *list = (IsPerson(source_p) && flags == UMODE_WALLOP)
		? &lclient_list
		: &local_oper_list;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, list->head) {
		struct Client *client_p = ptr->data;

		if(client_p->umodes & flags)
			send_linebuf(client_p,
				     msgbuf_cache_get(&msgbuf_cache,
						      client_caps_only(client_p)));
	}

	msgbuf_cache_free(&msgbuf_cache);
}

/* -------------------------------------------------------------------------
 * Kill distribution
 * ---------------------------------------------------------------------- */

/* Issue a KILL to `target_p` for client `diedie`. */
void
kill_client(struct Client *target_p, struct Client *diedie,
	    const char *pattern, ...)
{
	va_list args;
	struct MsgBuf msgbuf;
	build_msgbuf_tags(&msgbuf, &me);

	buf_head_t linebuf;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };

	op_linebuf_newbuf(&linebuf);
	va_start(args, pattern);
	linebuf_put_tagsf(&linebuf, &msgbuf, target_p, &strings,
			  ":%s KILL %s :",
			  get_id(&me, target_p),
			  get_id(diedie, target_p));
	va_end(args);

	send_linebuf(target_p, &linebuf);
	op_linebuf_donebuf(&linebuf);
}

/*
 * kill_client_serv_butone - broadcast a KILL for `target_p` to all servers.
 *
 * Skips `one->from` unless that server uses TS6 IDs, in which case it still
 * needs the kill to properly track the client going away.
 */
void
kill_client_serv_butone(struct Client *one, struct Client *target_p,
			const char *pattern, ...)
{
	va_list args;
	buf_head_t op_linebuf_id;
	op_strf_t strings = { .format = pattern, .format_args = &args, .next = NULL };

	op_linebuf_newbuf(&op_linebuf_id);

	va_start(args, pattern);
	linebuf_put_msgf(&op_linebuf_id, &strings,
			 ":%s KILL %s :",
			 use_id(&me), use_id(target_p));
	va_end(args);

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, serv_list.head) {
		struct Client *client_p = ptr->data;

		if(one != NULL && client_p == one->from &&
		   (!has_id(client_p) || !has_id(target_p)))
			continue;

		send_linebuf(client_p, &op_linebuf_id);
	}

	op_linebuf_donebuf(&op_linebuf_id);
}
