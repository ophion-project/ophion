/*
 * ophion: next-generation ircd.
 * m_mseq.c: CAP_MSEQ mode-sequence incremental resync protocol.
 *
 * Protocol messages implemented here:
 *
 *   MSEQ <channel> <seq>
 *     Sent by a server after every mode change to advertise the channel's
 *     new mode_seq.  Recipients compare against their own mode_seq for the
 *     channel; if they are behind they send RESYNC to request missing deltas.
 *
 *   MSYNC <channel> <from_seq>
 *     Request from a server that is behind.  We walk our mode_log and send
 *     MRESYNC for each entry whose seq > from_seq.  If the log does not go
 *     back far enough (the gap is too large) we fall back to a full SJOIN
 *     channel burst via burst_channel_one().
 *     (Command is named MSYNC not RESYNC to avoid a top-level command
 *     conflict with m_hashcheck, which registers ENCAP RESYNC.)
 *
 *   MRESYNC <channel> <seq> <channelts> <modes> [params...]
 *     One replayed mode change.  The receiver applies it exactly like a TMODE:
 *     TS check, then set_channel_mode().  If local mode_seq is already >= seq
 *     (duplicate delivery) the message is silently dropped.
 *
 * Burst synchronisation:
 *   The burst_finished hook fires after we finish bursting channel state to a
 *   newly linked server.  We send MSEQ for every channel that has at least
 *   one recorded mode change (mode_seq > 0) so the new peer can adopt our
 *   sequence counter.  Because the new server's mode_seq is 0 for those
 *   channels, ms_mseq() detects mode_seq==0 and performs a direct update
 *   (no RESYNC) — the SJOIN burst already delivered the current state.
 *
 * Copyright (C) 2026 ophion development team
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
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "hook.h"
#include "ircd.h"
#include "logger.h"
#include "modules.h"
#include "msg.h"
#include "parse.h"
#include "s_serv.h"
#include "send.h"

static const char mseq_desc[] =
	"CAP_MSEQ mode-sequence incremental resync (MSEQ/MSYNC/MRESYNC)";

/* Maximum MSYNC replies per channel per second.
 * A peer that exceeds this is either in a tight resync loop or is
 * deliberately probing us; either way, silence it for the rest of the
 * current second rather than doing repeated log-replays or full bursts. */
#define MSEQ_MSYNC_MAX_RATE  5

/* Forward declarations */
static void ms_mseq(struct MsgBuf *, struct Client *, struct Client *,
                    int, const char **);
static void ms_resync(struct MsgBuf *, struct Client *, struct Client *,
                      int, const char **);
static void ms_mresync(struct MsgBuf *, struct Client *, struct Client *,
                       int, const char **);
static void h_mseq_burst_finished(void *);

/* ---- Message table ------------------------------------------------------ */

/* MSEQ <channel> <seq>   — server-to-server only */
struct Message mseq_msgtab = {
	"MSEQ", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_mseq, 3}, {ms_mseq, 3}, mg_ignore, mg_ignore}
};

/* MSYNC <channel> <from_seq>   — server-to-server only
 * (named MSYNC rather than RESYNC to avoid collision with m_hashcheck's
 * ENCAP RESYNC handler, which also registers a top-level RESYNC command.) */
struct Message resync_msgtab = {
	"MSYNC", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_resync, 3}, {ms_resync, 3}, mg_ignore, mg_ignore}
};

/* MRESYNC <channel> <seq> <channelts> <modes> [params...]
 * Minimum 5 params: MRESYNC, channel, seq, channelts, modes */
struct Message mresync_msgtab = {
	"MRESYNC", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_mresync, 5}, {ms_mresync, 5}, mg_ignore, mg_ignore}
};

mapi_clist_av1 mseq_clist[] = {
	&mseq_msgtab, &resync_msgtab, &mresync_msgtab, NULL
};

/* ---- Hook list ---------------------------------------------------------- */

mapi_hfn_list_av1 mseq_hfnlist[] = {
	{ "burst_finished", (hookfn) h_mseq_burst_finished, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

/* =========================================================================
 * ms_mseq - :sid MSEQ <channel> <seq>
 *
 * A peer server is advertising the mode_seq it just assigned to <channel>
 * after a mode change.
 *
 * Decision table:
 *   local seq == received seq  → already in sync, no action
 *   local seq == 0             → first MSEQ for this channel after a burst;
 *                                adopt the sender's seq directly (the SJOIN
 *                                already gave us the correct channel state)
 *   local seq < received seq   → we are behind; request missing deltas
 *   local seq > received seq   → we are ahead (TS collision / reorder); ignore
 * ========================================================================= */
static void
ms_mseq(struct MsgBuf *msgbuf_p, struct Client *client_p,
        struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p;

	if (!IsServer(source_p))
		return;

	const char *chname = parv[1];
	unsigned long long seq_ull = strtoull(parv[2], NULL, 10);
	uint64_t seq = (uint64_t)seq_ull;

	struct Channel *chptr = find_channel(chname);
	if (chptr == NULL)
		return;

	if (chptr->mode_seq == seq)
		return; /* already in sync */

	if (chptr->mode_seq == 0 && seq > 0)
	{
		/*
		 * This server has no recorded mode history for the channel yet
		 * (mode_seq == 0 means either a brand-new channel or one whose
		 * sequence was never initialised).  The SJOIN burst already
		 * gave us the current channel state, so we just need to adopt
		 * the sender's seq counter so future gap detection works.
		 */
		chptr->mode_seq = seq;
		return;
	}

	if (chptr->mode_seq < seq)
	{
		/*
		 * We are behind.  Ask the sender to replay the missing deltas.
		 * We pass our current seq as "from_seq" so the sender knows
		 * exactly where to start replaying from.
		 */
		ilog(L_SERVER,
		     "MSEQ gap on %s: local=%" "llu" " remote=%" "llu" " from %s — sending MSYNC",
		     chname,
		     (unsigned long long)chptr->mode_seq,
		     (unsigned long long)seq,
		     source_p->name);

		sendto_one(source_p, ":%s MSYNC %s %llu",
		           use_id(&me), chname,
		           (unsigned long long)chptr->mode_seq);
	}
	/* chptr->mode_seq > seq: we are ahead — ignore silently */
}

/* =========================================================================
 * ms_resync - :sid MSYNC <channel> <from_seq>
 *
 * A peer wants mode-change deltas since from_seq.
 *
 * If our log contains all entries since from_seq+1, we replay them via
 * MRESYNC.  Otherwise (the gap is too large or the log is empty) we fall
 * back to a full channel burst via burst_channel_one().
 *
 * After replaying (or bursting), we send a final MSEQ so the peer knows
 * what our current seq is.
 * ========================================================================= */
static void
ms_resync(struct MsgBuf *msgbuf_p, struct Client *client_p,
          struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p;

	if (!IsServer(source_p))
		return;

	const char *chname = parv[1];
	uint64_t from_seq = (uint64_t)strtoull(parv[2], NULL, 10);

	struct Channel *chptr = find_channel(chname);
	if (chptr == NULL)
	{
		/*
		 * We don't know this channel — nothing to send.
		 * The requesting server will clean up on its own.
		 */
		return;
	}

	/*
	 * Rate-limit MSYNC responses per channel per second.
	 *
	 * Each MSYNC reply costs either a log-replay (O(MSEQ_LOG_MAX)) or a
	 * full SJOIN burst.  A rogue or looping peer could trigger many of
	 * these per second on a large number of channels, constituting a DoS.
	 * We allow at most MSEQ_MSYNC_MAX_RATE replies per channel per wall-
	 * clock second; excess requests are silently dropped.
	 */
	{
		time_t now = op_current_time();
		if (chptr->last_msync_sec != now)
		{
			chptr->last_msync_sec = now;
			chptr->msync_burst    = 0;
		}
		if (chptr->msync_burst >= MSEQ_MSYNC_MAX_RATE)
		{
			ilog(L_SERVER,
			     "MSEQ MSYNC rate-limited for %s from %s "
			     "(%d+ requests this second)",
			     chname, source_p->name,
			     (int)MSEQ_MSYNC_MAX_RATE);
			return;
		}
		chptr->msync_burst++;
	}

	/*
	 * Check whether our log can satisfy the request.
	 * The log is a FIFO ordered by seq (oldest at head).
	 * We can satisfy incrementally only if the oldest entry covers
	 * from_seq + 1 (i.e. oldest->seq <= from_seq + 1).
	 */
	bool do_full_burst = true;

	if (chptr->mode_log_len > 0)
	{
		struct ModeLogEntry *oldest = chptr->mode_log.head->data;
		if (oldest->seq <= from_seq + 1)
			do_full_burst = false;
	}

	if (do_full_burst)
	{
		ilog(L_SERVER,
		     "MSEQ RESYNC for %s from %s: log cannot satisfy from_seq=%llu"
		     " (log_len=%zu), falling back to full burst",
		     chname, source_p->name,
		     (unsigned long long)from_seq,
		     chptr->mode_log_len);

		burst_channel_one(source_p, chptr);
	}
	else
	{
		/* Replay log entries whose seq > from_seq. */
		op_dlink_node *ptr;
		int replayed = 0;

		OP_DLINK_FOREACH(ptr, chptr->mode_log.head)
		{
			struct ModeLogEntry *e = ptr->data;
			if (e->seq <= from_seq)
				continue;

			/*
			 * MRESYNC <channel> <seq> <channelts> <modes> [params]
			 *
			 * If parabuf is non-empty we add a space between modes
			 * and the params.
			 */
			sendto_one(source_p, ":%s MRESYNC %s %llu %ld %s%s%s",
			           use_id(&me),
			           chptr->chname,
			           (unsigned long long)e->seq,
			           (long)chptr->channelts,
			           e->modebuf,
			           *e->parabuf ? " " : "",
			           e->parabuf);
			replayed++;
		}

		ilog(L_SERVER,
		     "MSEQ RESYNC for %s to %s: replayed %d delta(s) from seq=%llu",
		     chname, source_p->name, replayed,
		     (unsigned long long)from_seq);
	}

	/*
	 * Always send a trailing MSEQ so the peer knows our current sequence
	 * number after the replay (or burst).  If the peer is now in sync it
	 * will ignore this; if it is still behind it will issue another RESYNC.
	 */
	sendto_one(source_p, ":%s MSEQ %s %llu",
	           use_id(&me), chptr->chname,
	           (unsigned long long)chptr->mode_seq);
}

/* =========================================================================
 * ms_mresync - :sid MRESYNC <channel> <seq> <channelts> <modes> [params...]
 *
 * Apply a replayed mode change delivered by RESYNC.
 *
 * This is structurally identical to TMODE: we run the standard TS check and
 * then call set_channel_mode() with the modes and params.  set_channel_mode()
 * will in turn increment mode_seq, append to the log, and propagate both
 * TMODE and MSEQ to any other connected servers, so the change fans out
 * correctly across the network.
 *
 * Guard: if chptr->mode_seq >= seq we already have this change (delivered
 * via a concurrent TMODE or an earlier MRESYNC) and drop it silently.
 * ========================================================================= */
static void
ms_mresync(struct MsgBuf *msgbuf_p, struct Client *client_p,
           struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p;

	if (!IsServer(source_p))
		return;

	/*
	 * parv[1] = channel name
	 * parv[2] = seq (uint64, the mode_seq value AFTER this change)
	 * parv[3] = channelts
	 * parv[4] = mode string (e.g. "+im-k")
	 * parv[5..] = optional parameters (UIDs / strings)
	 */
	const char *chname = parv[1];
	uint64_t seq = (uint64_t)strtoull(parv[2], NULL, 10);
	time_t channelts = (time_t)atol(parv[3]);

	if (!IsChanPrefix(chname[0]) || !check_channel_name(chname))
		return;

	struct Channel *chptr = find_channel(chname);
	if (chptr == NULL)
		return;

	/* TS check: discard stale changes for a channel we rebuilt with
	 * an older TS (which means all prior modes were cleared). */
	if (channelts > chptr->channelts)
		return;

	/* Duplicate / out-of-order guard. */
	if (chptr->mode_seq >= seq)
		return;

	/*
	 * Apply the modes.  parv+4 = [modes, param1, param2, ...], which is
	 * the same layout that ms_tmode() passes to set_channel_mode().
	 * set_channel_mode() will increment mode_seq, log the change, and
	 * send MSEQ + TMODE to other peers.
	 */
	set_channel_mode(client_p, source_p, chptr, NULL, parc - 4, parv + 4);
}

/* =========================================================================
 * h_mseq_burst_finished - hook: burst_finished
 *
 * After we finish sending channel state to a newly linked server, advertise
 * our mode_seq for every channel that has recorded mode changes.  The new
 * server's mode_seq for those channels is 0 (they were just created from
 * the SJOIN burst), so ms_mseq() on the remote end will perform a direct
 * seq-counter adoption instead of triggering RESYNC.
 * ========================================================================= */
static void
h_mseq_burst_finished(void *vdata)
{
	hook_data_client *hclientinfo = vdata;
	struct Client *server_p = hclientinfo->client;

	if (!IsCapable(server_p, CAP_MSEQ))
		return;

	struct Channel *chptr;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, global_channel_list.head)
	{
		chptr = ptr->data;

		if (*chptr->chname != '#')
			continue;

		if (chptr->mode_seq == 0)
			continue; /* no mode history — nothing to advertise */

		sendto_one(server_p, ":%s MSEQ %s %llu",
		           me.id, chptr->chname,
		           (unsigned long long)chptr->mode_seq);
	}
}

DECLARE_MODULE_AV2(mseq, NULL, NULL, mseq_clist, NULL, mseq_hfnlist, NULL, NULL, mseq_desc);
