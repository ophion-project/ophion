/*
 * ophion: next-generation ircd.
 * m_hashcheck.c: ENCAP HASHCHECK desync detection + ENCAP RESYNC recovery.
 *
 * CAP_HASHCHECK protocol:
 *
 *   Periodically (every HASHCHECK_INTERVAL seconds) each server broadcasts:
 *     :SID ENCAP * HASHCHECK #channel <hash_hex> <channel_ts>
 *
 *   Receiving servers compare the hash against their local channel state.
 *   A mismatch means the sending server has a different view of the channel,
 *   which is a desync.  The local server sends back:
 *     :SID ENCAP <remote_SID> RESYNC #channel
 *
 *   On receiving RESYNC the local server re-bursts the channel (SJOIN +
 *   ban lists + topic + MLOCK) to the requesting server to heal the desync.
 *
 * Hash function: FNV-64 over (sorted member UIDs \0 channel_modes \0 channel_ts).
 * Sorting UIDs ensures the hash is independent of membership list order.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "ircd.h"
#include "msg.h"
#include "modules.h"
#include "parse.h"
#include "send.h"
#include "s_serv.h"
#include "logger.h"
#include "match.h"
#include "s_stats.h"

static const char hashcheck_desc[] =
	"Provides ENCAP HASHCHECK and ENCAP RESYNC for desync detection and self-healing";

static void ms_hashcheck(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_resync(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void hashcheck_broadcast(void *unused);

/* How often to broadcast hashes (seconds). */
#define HASHCHECK_INTERVAL 60

/* FNV-64 constants. */
#define FNV64_PRIME  0x00000100000001B3ULL
#define FNV64_OFFSET 0xcbf29ce484222325ULL

/* ---- FNV-64 hash --------------------------------------------------------- */

static uint64_t
fnv64_buf(uint64_t h, const void *data, size_t len)
{
	const uint8_t *p = data;
	for(size_t i = 0; i < len; i++)
	{
		h ^= (uint64_t)p[i];
		h *= FNV64_PRIME;
	}
	return h;
}

static uint64_t
fnv64_str(uint64_t h, const char *s)
{
	return fnv64_buf(h, s, strlen(s));
}

/* ---- Channel state hash -------------------------------------------------- */

/*
 * Comparison function for qsort — sort UID strings lexicographically.
 * Member UIDs are constant-length (9 chars), so strcmp is fine.
 */
static int
uid_cmp(const void *a, const void *b)
{
	return strcmp(*(const char **)a, *(const char **)b);
}

/*
 * channel_state_hash - compute a 64-bit FNV hash of a channel's current state.
 *
 * Covers: sorted member UIDs + their privilege flags, channel modes, TS.
 * This detects membership desyncs, mode desyncs, and TS mismatches.
 */
static uint64_t
channel_state_hash(struct Channel *chptr)
{
	uint64_t h = FNV64_OFFSET;

	/* Channel TS and name. */
	char tsbuf[32];
	snprintf(tsbuf, sizeof(tsbuf), "%ld", (long)chptr->channelts);
	h = fnv64_str(h, tsbuf);
	h = fnv64_str(h, chptr->chname);

	/* Channel modes (canonical string). */
	char modestr[256];
	/* channel_modes() needs a client arg for parameter visibility; use &me. */
	snprintf(modestr, sizeof(modestr), "%s", channel_modes(chptr, &me));
	h = fnv64_str(h, modestr);

	/* Sorted member UIDs + privilege prefix. */
	size_t nmembers = op_dlink_list_length(&chptr->members);
	if(nmembers == 0)
		return h;

	/* Build array of "PFX:UID" strings (static buffer per entry). */
	const char **uids = op_malloc(nmembers * sizeof(char *));
	/* prefix (up to 4) + ':' + UID/name (up to NAMELEN=63) + '\0' = 69 max */
	char *strbuf = op_malloc(nmembers * 72);

	op_dlink_node *ptr;
	size_t i = 0;
	OP_DLINK_FOREACH(ptr, chptr->members.head)
	{
		struct membership *msptr = ptr->data;
		char *s = strbuf + i * 72;
		snprintf(s, 72, "%s:%s",
		         find_channel_status(msptr, 0),
		         use_id(msptr->client_p));
		uids[i++] = s;
	}

	qsort(uids, nmembers, sizeof(char *), uid_cmp);

	for(size_t j = 0; j < nmembers; j++)
		h = fnv64_str(h, uids[j]);

	op_free(uids);
	op_free(strbuf);

	return h;
}

/* ---- message table ------------------------------------------------------- */

struct Message hashcheck_msgtab = {
	"HASHCHECK", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {ms_hashcheck, 3}, mg_ignore}
};

struct Message resync_msgtab = {
	"RESYNC", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {ms_resync, 2}, mg_ignore}
};

mapi_clist_av1 hashcheck_clist[] = { &hashcheck_msgtab, &resync_msgtab, NULL };

static struct ev_entry *hashcheck_ev = NULL;

static int
hashcheck_modinit(void)
{
	hashcheck_ev = op_event_addish("hashcheck_broadcast", hashcheck_broadcast, NULL,
	                               HASHCHECK_INTERVAL);
	return 0;
}

static void
hashcheck_modfini(void)
{
	if(hashcheck_ev != NULL)
	{
		op_event_delete(hashcheck_ev);
		hashcheck_ev = NULL;
	}
}

DECLARE_MODULE_AV2(hashcheck, hashcheck_modinit, hashcheck_modfini,
                   hashcheck_clist, NULL, NULL, NULL, NULL,
                   hashcheck_desc);

/* ---- periodic broadcast -------------------------------------------------- */

/*
 * hashcheck_broadcast - compute and broadcast channel state hashes to all
 * servers that support CAP_HASHCHECK.
 */
static void
hashcheck_broadcast(void *unused)
{
	(void)unused;

	/* Only broadcast if we have at least one server link that supports it. */
	bool any_capable = false;
	op_dlink_node *sptr;
	OP_DLINK_FOREACH(sptr, serv_list.head)
	{
		struct Client *serv = sptr->data;
		if(IsCapable(serv, CAP_HASHCHECK))
		{
			any_capable = true;
			break;
		}
	}
	if(!any_capable)
		return;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, global_channel_list.head)
	{
		struct Channel *chptr = ptr->data;
		if(*chptr->chname != '#')
			continue;

		uint64_t h = channel_state_hash(chptr);

		sendto_server(NULL, chptr, CAP_HASHCHECK, 0,
		              ":%s ENCAP * HASHCHECK %s %016llx %ld",
		              me.id, chptr->chname,
		              (unsigned long long)h,
		              (long)chptr->channelts);
	}
}

/* ---- HASHCHECK handler --------------------------------------------------- */

/*
 * ms_hashcheck - ENCAP HASHCHECK #channel <hash_hex> <channel_ts>
 *
 * parv[1] = channel name
 * parv[2] = FNV-64 hash (16 hex digits)
 * parv[3] = channel TS
 */
static void
ms_hashcheck(struct MsgBuf *msgbuf_p, struct Client *client_p,
             struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p;

	struct Channel *chptr = find_channel(parv[1]);
	if(chptr == NULL)
		return; /* we don't have this channel — nothing to check */

	uint64_t remote_hash = strtoull(parv[2], NULL, 16);
	uint64_t local_hash  = channel_state_hash(chptr);

	if(remote_hash == local_hash)
		return; /* in sync — nothing to do */

	/* Desync detected. Log it and request re-burst from the source. */
	ilog(L_SERVER,
	     "HASHCHECK desync: %s reports hash %s for %s (our hash: %016llx) — sending RESYNC",
	     source_p->name, parv[2], parv[1], (unsigned long long)local_hash);

	sendto_realops_snomask(SNO_DEBUG, L_ALL,
	     "Desync detected: %s/%s disagrees on %s (remote=%s local=%016llx)",
	     source_p->name, client_p->name, parv[1], parv[2],
	     (unsigned long long)local_hash);

	/* Ask source server to re-burst the channel to us.
	 * Use server names (not SIDs) as the ENCAP target so that ms_encap's
	 * match(parv[1], me.name) check fires correctly on the receiving side. */
	if(IsServer(source_p) && source_p->localClient != NULL)
	{
		sendto_one(source_p, ":%s ENCAP %s RESYNC %s",
		           me.name, source_p->name, parv[1]);
	}
	else if(IsServer(client_p))
	{
		sendto_one(client_p, ":%s ENCAP %s RESYNC %s",
		           me.name, client_p->name, parv[1]);
	}
}

/* ---- RESYNC handler ------------------------------------------------------ */

/*
 * ms_resync - ENCAP <us> RESYNC #channel
 *
 * A remote server (source_p) is asking us to re-burst channel state.
 * We send a full SJOIN + bans + topic burst for the channel to client_p.
 *
 * parv[1] = channel name
 */
static void
ms_resync(struct MsgBuf *msgbuf_p, struct Client *client_p,
          struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p; (void)source_p;

	if(!IsServer(client_p))
		return;

	struct Channel *chptr = find_channel(parv[1]);
	if(chptr == NULL)
	{
		/* We don't have this channel — tell them it's gone. */
		sendto_one(client_p, ":%s ENCAP %s RESYNC-NOCHAN %s",
		           me.id, client_p->id, parv[1]);
		return;
	}

	ilog(L_SERVER, "RESYNC: re-bursting %s to %s on request",
	     parv[1], client_p->name);

	burst_channel_one(client_p, chptr);
}
