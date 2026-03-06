/*
 * ophion: next-generation ircd.
 * channel.c: Channel management — membership, bans, modes, flood control.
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
#include "channel.h"
#include "chmode.h"
#include "client.h"
#include "hash.h"
#include "hook.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"
#include "whowas.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "logger.h"
#include "s_assert.h"
#include "propertyset.h"
#include "channel_access.h"

/* -------------------------------------------------------------------------
 * Globals and block heaps
 * ---------------------------------------------------------------------- */

struct config_channel_entry ConfigChannel;
op_dlink_list global_channel_list;

static op_bh *channel_heap;
static op_bh *ban_heap;
static op_bh *topic_heap;
static op_bh *member_heap;

/* -------------------------------------------------------------------------
 * Membership hash — O(1) lookup for find_channel_membership()
 *
 * Keyed on (channel pointer, client pointer) via pointer-bit mixing.
 * The hash avoids scanning per-channel or per-user lists on every message.
 * ---------------------------------------------------------------------- */

#define MEMBERSHIP_HASH_BITS 14
#define MEMBERSHIP_HASH_SIZE (1u << MEMBERSHIP_HASH_BITS) /* 16 384 buckets */

static op_dlink_list membership_hash[MEMBERSHIP_HASH_SIZE];

static inline unsigned int
membership_hash_fn(const struct Channel *chptr, const struct Client *client_p)
{
	uintptr_t a = (uintptr_t)chptr;
	uintptr_t b = (uintptr_t)client_p;
	uint32_t  h = (uint32_t)(a ^ (b >> 3) ^ (b << 13));

	h ^= h >> 16;
	h *= UINT32_C(0x45d9f3b);
	h ^= h >> 16;
	return h & (MEMBERSHIP_HASH_SIZE - 1);
}

/* -------------------------------------------------------------------------
 * Hook handles
 * ---------------------------------------------------------------------- */

static int h_can_join;
static int h_can_send;
int        h_get_channel_access;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

void
init_channels(void)
{
	channel_heap = op_bh_create(sizeof(struct Channel),
				    CHANNEL_HEAP_SIZE, "channel_heap");
	ban_heap     = op_bh_create(sizeof(struct Ban),
				    BAN_HEAP_SIZE,     "ban_heap");
	topic_heap   = op_bh_create(TOPICLEN + 1 + USERHOST_REPLYLEN,
				    TOPIC_HEAP_SIZE,   "topic_heap");
	member_heap  = op_bh_create(sizeof(struct membership),
				    MEMBER_HEAP_SIZE,  "member_heap");

	h_can_join          = register_hook("can_join");
	h_can_send          = register_hook("can_send");
	h_get_channel_access = register_hook("get_channel_access");

	op_event_addish("expire_channel_bans", expire_channel_bans, NULL, 60);
}

/* -------------------------------------------------------------------------
 * Privilege-bucket management
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * Flat hot-array helpers for the three filtered privilege buckets.
 *
 * Each set of helpers mirrors the local_hot[] pattern:
 *   _hot_insert  — append to the array, growing capacity as needed; sets *_idx
 *   _hot_remove  — O(1) swap-delete using the stored *_idx; clears *_idx
 *
 * When removing, if the removed slot is not the last element, the last
 * element is copied into the vacated slot and its *_idx is updated.
 * ---------------------------------------------------------------------- */

static void
ops_hot_insert(struct Channel *chptr, struct membership *m)
{
	if(chptr->ops_count >= chptr->ops_cap) {
		uint32_t new_cap = chptr->ops_cap ? chptr->ops_cap * 2 : 8;
		if(__builtin_expect(new_cap < chptr->ops_cap, 0))
			new_cap = (uint32_t)(SIZE_MAX / sizeof(membership_hot_t));
		chptr->ops_hot = op_realloc(chptr->ops_hot,
					    new_cap * sizeof(membership_hot_t));
		chptr->ops_cap = new_cap;
	}
	m->ops_idx = chptr->ops_count;
	chptr->ops_hot[chptr->ops_count++] = (membership_hot_t){ m->client_p, m };
}

static void
ops_hot_remove(struct Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->ops_count;
	if(idx < last) {
		chptr->ops_hot[idx] = chptr->ops_hot[last];
		chptr->ops_hot[idx].msptr->ops_idx = idx;
	}
}

static void
voice_hot_insert(struct Channel *chptr, struct membership *m)
{
	if(chptr->voice_count >= chptr->voice_cap) {
		uint32_t new_cap = chptr->voice_cap ? chptr->voice_cap * 2 : 8;
		if(__builtin_expect(new_cap < chptr->voice_cap, 0))
			new_cap = (uint32_t)(SIZE_MAX / sizeof(membership_hot_t));
		chptr->voice_hot = op_realloc(chptr->voice_hot,
					      new_cap * sizeof(membership_hot_t));
		chptr->voice_cap = new_cap;
	}
	m->voice_idx = chptr->voice_count;
	chptr->voice_hot[chptr->voice_count++] = (membership_hot_t){ m->client_p, m };
}

static void
voice_hot_remove(struct Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->voice_count;
	if(idx < last) {
		chptr->voice_hot[idx] = chptr->voice_hot[last];
		chptr->voice_hot[idx].msptr->voice_idx = idx;
	}
}

static void
talk_hot_insert(struct Channel *chptr, struct membership *m)
{
	if(chptr->talk_count >= chptr->talk_cap) {
		uint32_t new_cap = chptr->talk_cap ? chptr->talk_cap * 2 : 8;
		if(__builtin_expect(new_cap < chptr->talk_cap, 0))
			new_cap = (uint32_t)(SIZE_MAX / sizeof(membership_hot_t));
		chptr->talk_hot = op_realloc(chptr->talk_hot,
					     new_cap * sizeof(membership_hot_t));
		chptr->talk_cap = new_cap;
	}
	m->talk_idx = chptr->talk_count;
	chptr->talk_hot[chptr->talk_count++] = (membership_hot_t){ m->client_p, m };
}

static void
talk_hot_remove(struct Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->talk_count;
	if(idx < last) {
		chptr->talk_hot[idx] = chptr->talk_hot[last];
		chptr->talk_hot[idx].msptr->talk_idx = idx;
	}
}

/*
 * channel_remove_from_buckets - remove a membership from every bucket it is
 * currently in and zero sendmask.
 *
 * send_all uses a dlink delete; ops/voice/talk use O(1) swap-delete on
 * the flat hot arrays via the stored *_idx fields.
 */
static void
channel_remove_from_buckets(struct membership *m)
{
	if(m->sendmask & PMASK_IN_ALL)
		op_dlinkDelete(&m->bucket_all_node, &m->chptr->send_all);
	if(m->sendmask & PMASK_IN_OPS) {
		ops_hot_remove(m->chptr, m->ops_idx);
		m->ops_idx = UINT32_MAX;
	}
	if(m->sendmask & PMASK_IN_VOICE) {
		voice_hot_remove(m->chptr, m->voice_idx);
		m->voice_idx = UINT32_MAX;
	}
	if(m->sendmask & PMASK_IN_TALK) {
		talk_hot_remove(m->chptr, m->talk_idx);
		m->talk_idx = UINT32_MAX;
	}
	m->sendmask = 0;
}

/*
 * channel_recompute_membership - rebuild bucket membership for one record.
 *
 * Removes the membership from any buckets it is currently in (using the old
 * sendmask), then recomputes sendmask from the current flags and re-inserts
 * into the correct buckets.
 *
 * Remote members are never placed in buckets; this function is a no-op for
 * them and leaves sendmask at 0.
 *
 * Call this after ANY change to:
 *   - msptr->flags   (join, +o/-o, +v/-v, +q/-q)
 *   - channel mode bits that affect privilege rules (none currently)
 *   - the member departing (remove_user_from_channel handles this directly)
 */
void
channel_recompute_membership(struct membership *m)
{
	/* Remove from current buckets using the old sendmask. */
	channel_remove_from_buckets(m);

	/* Remote members are never placed in send buckets. */
	if(!MyClient(m->client_p))
		return;

	uint32_t mask = 0;

	/*
	 * Every local member can receive normal channel messages.
	 * Bucket: send_all.
	 */
	mask |= PMASK_IN_ALL;
	op_dlinkAdd(m, &m->bucket_all_node, &m->chptr->send_all);

	if(m->flags & (CHFL_CHANOP | CHFL_OWNER)) {
		/*
		 * Ops and admins receive @#channel status messages and
		 * op-moderated (=) deliveries.
		 * Hot arrays: ops_hot (ops only) and voice_hot (ops+voiced).
		 */
		mask |= PMASK_IN_OPS | PMASK_IN_VOICE;
		ops_hot_insert(m->chptr, m);
		voice_hot_insert(m->chptr, m);
	} else if(m->flags & CHFL_VOICE) {
		/*
		 * Voiced-only members receive +#channel status messages but
		 * are excluded from @#channel (ops-only) sends.
		 * Hot array: voice_hot only.
		 */
		mask |= PMASK_IN_VOICE;
		voice_hot_insert(m->chptr, m);
	}

	/*
	 * talk_hot: members who may currently speak.
	 *   +m set   → only ops/voiced (CHFL_CHANOP | CHFL_OWNER | CHFL_VOICE)
	 *   +m clear → every member (mirrors send_all)
	 */
	if(!(m->chptr->mode.mode & MODE_MODERATED) ||
	   (m->flags & (CHFL_CHANOP | CHFL_OWNER | CHFL_VOICE))) {
		mask |= PMASK_IN_TALK;
		talk_hot_insert(m->chptr, m);
	}

	m->sendmask = mask;
}

/*
 * channel_recompute_all_local - recompute bucket membership for every local
 * member of chptr.
 *
 * Call this after any channel-wide mode change that affects send_can_talk
 * eligibility (e.g. +m/-m).  Per-member changes (+o/-o, +v/-v, join, part)
 * are handled individually by channel_recompute_membership().
 */
void
channel_recompute_all_local(struct Channel *chptr)
{
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, chptr->locmembers.head) {
		struct membership *m = ptr->data;
		channel_recompute_membership(m);
	}
}

/* -------------------------------------------------------------------------
 * Channel and ban allocation
 * ---------------------------------------------------------------------- */

struct Channel *
allocate_channel(const char *chname)
{
	struct Channel *chptr = op_bh_alloc(channel_heap);
	chptr->chname = op_strdup(chname);
	return chptr;
}

void
free_channel(struct Channel *chptr)
{
	channel_modelog_free(chptr);
	op_free(chptr->chname);
	op_free(chptr->mode_lock);
	op_bh_free(channel_heap, chptr);
}

struct Ban *
allocate_ban(const char *banstr, const char *who, const char *forward)
{
	struct Ban *bptr = op_bh_alloc(ban_heap);
	bptr->banstr  = op_strdup(banstr);
	bptr->who     = op_strdup(who);
	bptr->forward = forward ? op_strdup(forward) : NULL;
	return bptr;
}

void
free_ban(struct Ban *bptr)
{
	op_free(bptr->banstr);
	op_free(bptr->who);
	op_free(bptr->forward);
	op_bh_free(ban_heap, bptr);
}

/* -------------------------------------------------------------------------
 * Mode-change log (CAP_MSEQ incremental resync)
 * ---------------------------------------------------------------------- */

/*
 * channel_modelog_free - free all entries in chptr->mode_log.
 *
 * Called from free_channel() and from channel_modelog_append() when the ring
 * is full and we need to evict the oldest entry.
 */
void
channel_modelog_free(struct Channel *chptr)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, chptr->mode_log.head)
	{
		struct ModeLogEntry *e = ptr->data;
		op_dlinkDelete(ptr, &chptr->mode_log);
		op_free(e->modebuf);
		op_free(e->parabuf);
		op_free(e);
	}
	chptr->mode_log_len = 0;
}

/*
 * channel_modelog_append - record a mode change in the channel's mode log.
 *
 * Builds a TS6-wire-form mode string (modebuf) and UID parameter string
 * (parabuf) from the ChModeChange array, then appends a new ModeLogEntry
 * to chptr->mode_log.
 *
 * When the ring is at capacity (MSEQ_LOG_MAX entries), the oldest entry is
 * freed first.  This is O(1): the list head is the oldest entry.
 *
 * mode_changes[i].id is used if non-empty (UID form); otherwise .arg is
 * used.  This mirrors the logic in send_cap_mode_changes().
 */
void
channel_modelog_append(struct Channel *chptr,
                       struct ChModeChange mode_changes[], int mode_count)
{
	char  modebuf[MODEBUFLEN + 2];
	char  parabuf[BUFSIZE];
	char *mbuf = modebuf;
	char *pbuf = parabuf;
	size_t pbl = 0;
	int dir = MODE_QUERY;

	parabuf[0] = '\0';

	for (int i = 0; i < mode_count; i++)
	{
		if (mode_changes[i].letter == 0)
			continue;

		const char *arg = !EmptyString(mode_changes[i].id)
			? mode_changes[i].id
			: mode_changes[i].arg;

		if (dir != mode_changes[i].dir)
		{
			*mbuf++ = (mode_changes[i].dir == MODE_ADD) ? '+' : '-';
			dir = mode_changes[i].dir;
		}
		*mbuf++ = mode_changes[i].letter;

		if (arg != NULL)
		{
			int len = snprintf(pbuf, sizeof(parabuf) - pbl, "%s ", arg);
			if (len > 0 && (size_t)len < sizeof(parabuf) - pbl)
			{
				pbuf += len;
				pbl  += (size_t)len;
			}
		}
	}
	*mbuf = '\0';

	/* Nothing to log if modebuf is empty. */
	if (mbuf == modebuf)
		return;

	/* Trim trailing space from parabuf. */
	if (pbl > 0 && parabuf[pbl - 1] == ' ')
		parabuf[--pbl] = '\0';

	/* Evict oldest entry if ring is full. */
	if (chptr->mode_log_len >= MSEQ_LOG_MAX)
	{
		struct ModeLogEntry *old = chptr->mode_log.head->data;
		op_dlinkDelete(&old->node, &chptr->mode_log);
		op_free(old->modebuf);
		op_free(old->parabuf);
		op_free(old);
		chptr->mode_log_len--;
	}

	struct ModeLogEntry *e = op_malloc(sizeof(*e));
	e->seq     = chptr->mode_seq;
	e->modebuf = op_strdup(modebuf);
	e->parabuf = op_strdup(parabuf);
	op_dlinkAddTail(e, &e->node, &chptr->mode_log);
	chptr->mode_log_len++;
}

/* -------------------------------------------------------------------------
 * Topic allocation (internal)
 *
 * topic and topic_info share one block-heap allocation to keep them
 * adjacent and reduce allocator overhead.
 * ---------------------------------------------------------------------- */

static void
allocate_topic(struct Channel *chptr)
{
	if(chptr == NULL)
		return;

	char *mem = op_bh_alloc(topic_heap);
	chptr->topic      = mem;
	chptr->topic_info = mem + TOPICLEN + 1;
	*chptr->topic      = '\0';
	*chptr->topic_info = '\0';
}

static void
free_topic(struct Channel *chptr)
{
	if(chptr == NULL || chptr->topic == NULL)
		return;

	op_bh_free(topic_heap, chptr->topic);
	chptr->topic      = NULL;
	chptr->topic_info = NULL;
}

/* -------------------------------------------------------------------------
 * Channel destruction
 * ---------------------------------------------------------------------- */

/* Release all bans in a ban/exception/invex/quiet list. */
void
free_channel_list(op_dlink_list *list)
{
	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, list->head)
		free_ban(ptr->data);

	list->head = list->tail = NULL;
	list->length = 0;
}

/* Tear down a channel completely: invites, lists, topic, hash, heap. */
void
destroy_channel(struct Channel *chptr)
{
	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->invites.head)
		del_invite(chptr, ptr->data);

	free_channel_list(&chptr->banlist);
	free_channel_list(&chptr->exceptlist);
	free_channel_list(&chptr->invexlist);

	propertyset_clear(&chptr->prop_list);
	channel_access_clear(chptr);
	free_topic(chptr);

	/* Release all flat hot-member arrays. */
	op_free(chptr->local_hot);
	chptr->local_hot   = NULL;
	chptr->local_count = 0;
	chptr->local_cap   = 0;

	op_free(chptr->ops_hot);
	chptr->ops_hot   = NULL;
	chptr->ops_count = 0;
	chptr->ops_cap   = 0;

	op_free(chptr->voice_hot);
	chptr->voice_hot   = NULL;
	chptr->voice_count = 0;
	chptr->voice_cap   = 0;

	op_free(chptr->talk_hot);
	chptr->talk_hot   = NULL;
	chptr->talk_count = 0;
	chptr->talk_cap   = 0;

	/* send_all dlist and the three flat arrays must be empty: every
	 * departing member removes itself via channel_remove_from_buckets(). */
	s_assert(chptr->send_all.length == 0);
	s_assert(chptr->ops_count       == 0);
	s_assert(chptr->voice_count     == 0);
	s_assert(chptr->talk_count      == 0);

	op_dlinkDelete(&chptr->node, &global_channel_list);
	del_from_channel_hash(chptr->chname, chptr);
	free_channel(chptr);
}


/* -------------------------------------------------------------------------
 * Membership management
 * ---------------------------------------------------------------------- */

/* O(1) lookup for a client's membership in a channel via the hash table. */
struct membership *
find_channel_membership(struct Channel *chptr, struct Client *client_p)
{
	if(!IsClient(client_p))
		return NULL;

	unsigned int bucket = membership_hash_fn(chptr, client_p);
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, membership_hash[bucket].head) {
		struct membership *msptr = ptr->data;
		if(msptr->chptr == chptr && msptr->client_p == client_p)
			return msptr;
	}

	return NULL;
}

/* Return the status prefix string for a membership (e.g. "@+", ".", "@"). */
const char *
find_channel_status(struct membership *msptr, int combine)
{
	/* NOTE: returns a pointer to a static buffer — not re-entrant. */
	static char buffer[4];
	char *p = buffer;

	if(is_admin(msptr)) {
		if(!combine) return ".";
		*p++ = '.';
	}
	if(is_chanop(msptr)) {
		if(!combine) return "@";
		*p++ = '@';
	}
	if(is_voiced(msptr))
		*p++ = '+';

	*p = '\0';
	return buffer;
}

/* Link a client into a channel's membership lists and the hash table. */
void
add_user_to_channel(struct Channel *chptr, struct Client *client_p, int flags)
{
	s_assert(client_p->user != NULL);
	if(client_p->user == NULL)
		return;

	struct membership *msptr = op_bh_alloc(member_heap);
	msptr->chptr    = chptr;
	msptr->client_p = client_p;
	msptr->flags    = flags;
	/* Sentinel: not yet in any flat hot array.  sendmask starts at 0
	 * (op_bh_alloc zeroes memory); channel_recompute_membership() will
	 * overwrite these with real indices if the member is eligible. */
	msptr->local_idx = UINT32_MAX;
	msptr->ops_idx   = UINT32_MAX;
	msptr->voice_idx = UINT32_MAX;
	msptr->talk_idx  = UINT32_MAX;

	op_dlinkAdd(msptr, &msptr->usernode, &client_p->user->channel);
	op_dlinkAdd(msptr, &msptr->channode, &chptr->members);
	op_dlinkAdd(msptr, &msptr->hashnode,
		    &membership_hash[membership_hash_fn(chptr, client_p)]);

	if(MyClient(client_p)) {
		op_dlinkAdd(msptr, &msptr->locchannode, &chptr->locmembers);

		/* Maintain the flat hot array for cache-friendly broadcast. */
		if(chptr->local_count >= chptr->local_cap) {
			uint32_t new_cap = chptr->local_cap ? chptr->local_cap * 2 : 8;
			if(__builtin_expect(new_cap < chptr->local_cap, 0))
				new_cap = (uint32_t)(SIZE_MAX / sizeof(membership_hot_t));
			chptr->local_hot = op_realloc(chptr->local_hot,
						      new_cap * sizeof(membership_hot_t));
			chptr->local_cap = new_cap;
		}
		msptr->local_idx = chptr->local_count;
		chptr->local_hot[chptr->local_count].client_p = client_p;
		chptr->local_hot[chptr->local_count].msptr    = msptr;
		chptr->local_count++;
	}

	/* Insert into the privilege buckets.  msptr->flags are already set
	 * above; sendmask starts at 0 from op_bh_alloc (which zeroes memory). */
	channel_recompute_membership(msptr);
}

/* Remove a membership from the channel's flat hot array.
 * O(1) swap-delete using the stored local_idx (mirrors ops/voice/talk removal). */
static void
remove_from_local_hot(struct Channel *chptr, struct membership *msptr)
{
	uint32_t idx  = msptr->local_idx;
	uint32_t last = --chptr->local_count;

	if(idx < last) {
		chptr->local_hot[idx] = chptr->local_hot[last];
		chptr->local_hot[idx].msptr->local_idx = idx;
	}
	msptr->local_idx = UINT32_MAX;
}

/* Unlink a membership record and destroy the channel if it becomes empty. */
void
remove_user_from_channel(struct membership *msptr)
{
	s_assert(msptr != NULL);
	if(msptr == NULL)
		return;

	struct Client  *client_p = msptr->client_p;
	struct Channel *chptr    = msptr->chptr;

	/* Remove from privilege buckets BEFORE freeing the record.  The
	 * sendmask tells us exactly which bucket lists to unlink from. */
	channel_remove_from_buckets(msptr);

	op_dlinkDelete(&msptr->usernode, &client_p->user->channel);
	op_dlinkDelete(&msptr->channode, &chptr->members);
	op_dlinkDelete(&msptr->hashnode,
		       &membership_hash[membership_hash_fn(chptr, client_p)]);

	if(client_p->servptr == &me) {
		op_dlinkDelete(&msptr->locchannode, &chptr->locmembers);
		remove_from_local_hot(chptr, msptr);
	}

	if(!(chptr->mode.mode & MODE_PERMANENT) &&
	   op_dlink_list_length(&chptr->members) == 0)
		destroy_channel(chptr);

	op_bh_free(member_heap, msptr);
}

/* Remove a client from every channel it is in (used on quit/kill). */
void
remove_user_from_channels(struct Client *client_p)
{
	if(client_p == NULL)
		return;

	bool is_local = (client_p->servptr == &me);

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, client_p->user->channel.head) {
		struct membership *msptr = ptr->data;
		struct Channel    *chptr = msptr->chptr;

		/* Remove from privilege buckets before the record is freed. */
		channel_remove_from_buckets(msptr);

		op_dlinkDelete(&msptr->channode, &chptr->members);
		op_dlinkDelete(&msptr->hashnode,
			       &membership_hash[membership_hash_fn(chptr, client_p)]);

		if(is_local) {
			op_dlinkDelete(&msptr->locchannode, &chptr->locmembers);
			remove_from_local_hot(chptr, msptr);
		}

		if(!(chptr->mode.mode & MODE_PERMANENT) &&
		   op_dlink_list_length(&chptr->members) == 0)
			destroy_channel(chptr);

		op_bh_free(member_heap, msptr);
	}

	client_p->user->channel.head   = NULL;
	client_p->user->channel.tail   = NULL;
	client_p->user->channel.length = 0;
}

/* Expire ban-cache stamps on all memberships of a client (after nick change). */
void
invalidate_bancache_user(struct Client *client_p)
{
	if(client_p == NULL)
		return;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, client_p->user->channel.head) {
		struct membership *msptr = ptr->data;
		msptr->bants  = 0;
		msptr->qbants = 0;
		msptr->flags &= ~(CHFL_BANNED | CHFL_QUIETED);
	}
}

/* -------------------------------------------------------------------------
 * JOIN broadcast
 * ---------------------------------------------------------------------- */

/*
 * send_channel_join - broadcast a JOIN to local channel members.
 *
 * Auditorium (+x): non-op joining users are only visible to ops; the
 * joining user always receives their own JOIN regardless.
 * extended-join capable clients receive account name and real name.
 * away-notify capable clients receive AWAY if the joiner is away.
 */
void
send_channel_join(struct Channel *chptr, struct Client *client_p)
{
	if(!IsClient(client_p))
		return;

	/* Auditorium: non-ops are hidden from regular members. */
	int audience = ALL_MEMBERS;
	struct membership *msptr = find_channel_membership(chptr, client_p);
	if(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x']) &&
	   msptr != NULL && !is_chanop_voiced(msptr))
		audience = ONLY_CHANOPS;

	const char *account = EmptyString(client_p->user->suser)
		? "*" : client_p->user->suser;

	sendto_channel_local_with_capability(client_p, audience,
					     NOCAPS, CLICAP_EXTENDED_JOIN, chptr,
					     ":%s!%s@%s JOIN %s",
					     client_p->name, client_p->username,
					     client_p->host, chptr->chname);

	sendto_channel_local_with_capability(client_p, audience,
					     CLICAP_EXTENDED_JOIN, NOCAPS, chptr,
					     ":%s!%s@%s JOIN %s %s :%s",
					     client_p->name, client_p->username,
					     client_p->host, chptr->chname,
					     account, client_p->info);

	/* The joining user must always see their own JOIN (auditorium). */
	if(audience != ALL_MEMBERS && MyClient(client_p)) {
		if(IsCapable(client_p, CLICAP_EXTENDED_JOIN))
			sendto_one(client_p, ":%s!%s@%s JOIN %s %s :%s",
				   client_p->name, client_p->username,
				   client_p->host, chptr->chname,
				   account, client_p->info);
		else
			sendto_one(client_p, ":%s!%s@%s JOIN %s",
				   client_p->name, client_p->username,
				   client_p->host, chptr->chname);
	}

	/* Propagate away status to away-notify clients. */
	if(client_p->user->away)
		sendto_channel_local_with_capability_butone(client_p, audience,
							    CLICAP_AWAY_NOTIFY, NOCAPS, chptr,
							    ":%s!%s@%s AWAY :%s",
							    client_p->name, client_p->username,
							    client_p->host, client_p->user->away);
}

/* -------------------------------------------------------------------------
 * Channel name validation
 * ---------------------------------------------------------------------- */

bool
check_channel_name(const char *name)
{
	s_assert(name != NULL);
	if(name == NULL)
		return false;

	for(; *name; name++) {
		if(!IsChanChar(*name))
			return false;
	}

	return true;
}

/* -------------------------------------------------------------------------
 * Invite management
 * ---------------------------------------------------------------------- */

void
del_invite(struct Channel *chptr, struct Client *who)
{
	op_dlinkFindDestroy(who,   &chptr->invites);
	op_dlinkFindDestroy(chptr, &who->user->invited);
}

/* -------------------------------------------------------------------------
 * Ban checking
 * ---------------------------------------------------------------------- */

/*
 * is_banned_list - check whether `who` is matched by any entry in `list`.
 *
 * If matched and ConfigChannel.use_except is set, the +e exception list is
 * also checked; an exception match short-circuits the ban.
 *
 * When `msptr` is non-NULL the result is cached in msptr->bants / CHFL_BANNED
 * so subsequent can_send() calls can skip the full list scan.
 *
 * When `forward` is non-NULL and a forwarding ban is hit, *forward is set to
 * the ban's target channel name.
 *
 * Returns CHFL_BAN if banned (no exception), CHFL_EXCEPTION if excepted, 0
 * if not matched.
 */
static int
is_banned_list(struct Channel *chptr, op_dlink_list *list,
	       struct Client *who, struct membership *msptr,
	       const struct matchset *ms, const char **forward)
{
	if(!MyClient(who))
		return 0;

	struct matchset ms_;
	if(ms == NULL) {
		matchset_for_client(who, &ms_);
		ms = &ms_;
	}

	/* Scan the ban list. */
	struct Ban *actualBan = NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, list->head) {
		actualBan = ptr->data;
		if(matches_mask(ms, actualBan->banstr) ||
		   match_extban(actualBan->banstr, who, chptr, CHFL_BAN))
			break;
		actualBan = NULL;
	}

	/* If matched, check the exception list. */
	if(actualBan != NULL && ConfigChannel.use_except) {
		OP_DLINK_FOREACH(ptr, chptr->exceptlist.head) {
			struct Ban *actualExcept = ptr->data;
			if(matches_mask(ms, actualExcept->banstr) ||
			   match_extban(actualExcept->banstr, who, chptr, CHFL_BAN)) {
				/* Excepted: cache and return. */
				if(msptr != NULL) {
					msptr->bants  = chptr->bants;
					msptr->flags &= ~CHFL_BANNED;
				}
				return CHFL_EXCEPTION;
			}
		}
	}

	/* Cache the ban/not-banned status in the membership record. */
	if(msptr != NULL) {
		msptr->bants = chptr->bants;
		if(actualBan != NULL) {
			msptr->flags |= CHFL_BANNED;
			return CHFL_BAN;
		}
		msptr->flags &= ~CHFL_BANNED;
		return 0;
	}

	/* Set the forward channel when applicable. */
	if(actualBan != NULL && actualBan->forward != NULL && forward != NULL)
		*forward = actualBan->forward;

	return actualBan != NULL ? CHFL_BAN : 0;
}

/*
 * is_quieted - check whether `who` is matched by the +Z quiet list.
 *
 * +e (ban exceptions) also lift a quiet restriction.
 * Caches the result in msptr->qbants / CHFL_QUIETED when msptr is given.
 *
 * Returns CHFL_QUIET if quieted (no exception), 0 otherwise.
 */
int
is_quieted(struct Channel *chptr, struct Client *who, struct membership *msptr)
{
	if(!MyClient(who))
		return 0;

	struct matchset ms;
	matchset_for_client(who, &ms);

	int result = 0;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, chptr->quietlist.head) {
		struct Ban *ban = ptr->data;
		if(matches_mask(&ms, ban->banstr) ||
		   match_extban(ban->banstr, who, chptr, CHFL_QUIET)) {
			result = CHFL_QUIET;
			break;
		}
	}

	/* +e exceptions also lift quiet restrictions. */
	if(result == CHFL_QUIET && ConfigChannel.use_except) {
		OP_DLINK_FOREACH(ptr, chptr->exceptlist.head) {
			struct Ban *ban = ptr->data;
			if(matches_mask(&ms, ban->banstr) ||
			   match_extban(ban->banstr, who, chptr, CHFL_EXCEPTION)) {
				result = 0;
				break;
			}
		}
	}

	/* Cache the result keyed by bants, mirroring the ban-cache pattern. */
	if(msptr != NULL) {
		msptr->qbants = chptr->bants;
		if(result == CHFL_QUIET)
			msptr->flags |= CHFL_QUIETED;
		else
			msptr->flags &= ~CHFL_QUIETED;
	}

	return result;
}

/* Thin wrapper: check the channel ban list (not the quiet list). */
int
is_banned(struct Channel *chptr, struct Client *who, struct membership *msptr,
	  const struct matchset *ms, const char **forward)
{
	return is_banned_list(chptr, &chptr->banlist, who, msptr, ms, forward);
}

/* -------------------------------------------------------------------------
 * Join permission check
 * ---------------------------------------------------------------------- */

/*
 * can_join - determine whether `source_p` may join `chptr`.
 *
 * Checks (in order): ban, key, invite-only, invite-exception, limit,
 * join throttle.  An active /INVITE overrides +l/+j/+r.  The h_can_join
 * hook allows modules to add further checks or overrides.
 *
 * Returns 0 if the client may join, or an ERR_* numeric on failure.
 * If `forward` is non-NULL and a forwarding condition is hit, *forward is
 * set to the target channel name.
 */
int
can_join(struct Client *source_p, struct Channel *chptr,
	 const char *key, const char **forward)
{
	s_assert(source_p->localClient != NULL);

	hook_data_channel moduledata = {
		.client   = source_p,
		.chptr    = chptr,
		.approved = 0,
	};

	struct matchset ms;
	matchset_for_client(source_p, &ms);

	/*
	 * Use do/while(false) as a structured early-exit so we always reach
	 * the hook call at the bottom, even when we've already set an error.
	 */
	do {
		/* --- Ban check ------------------------------------------ */
		if(is_banned(chptr, source_p, NULL, &ms, forward) == CHFL_BAN) {
			moduledata.approved = ERR_BANNEDFROMCHAN;
			break;
		}

		/* --- Key check ------------------------------------------ */
		if(*chptr->mode.key &&
		   (EmptyString(key) || irccmp(chptr->mode.key, key))) {
			moduledata.approved = ERR_BADCHANNELKEY;
			break;
		}

		/* From here on a failure may forward to another channel. */
		if(forward)
			*forward = chptr->mode.forward;

		/* --- Invite-only (+i) ----------------------------------- */
		op_dlink_node *invite = NULL;

		if(chptr->mode.mode & MODE_INVITEONLY) {
			OP_DLINK_FOREACH(invite, source_p->user->invited.head) {
				if(invite->data == chptr)
					break;
			}
			if(invite == NULL) {
				/* No explicit invite — check +I (invex) list. */
				if(!ConfigChannel.use_invex) {
					moduledata.approved = ERR_INVITEONLYCHAN;
				} else {
					op_dlink_node *iptr;
					OP_DLINK_FOREACH(iptr, chptr->invexlist.head) {
						struct Ban *invex = iptr->data;
						if(matches_mask(&ms, invex->banstr) ||
						   match_extban(invex->banstr, source_p,
								chptr, CHFL_INVEX))
							break;
					}
					if(iptr == NULL)
						moduledata.approved = ERR_INVITEONLYCHAN;
				}
			}
		}

		/* --- Limit (+l) and join throttle (+j) ------------------ */
		int limit_err = 0;

		if(chptr->mode.limit &&
		   op_dlink_list_length(&chptr->members) >=
		   (unsigned long)chptr->mode.limit)
			limit_err = ERR_CHANNELISFULL;

		if(chptr->mode.join_num > 0 && chptr->mode.join_time > 0 &&
		   (op_current_time() - chptr->join_delta <= chptr->mode.join_time) &&
		   chptr->join_count >= chptr->mode.join_num)
			limit_err = ERR_THROTTLE;

		/* An active /INVITE overrides +l and +j. */
		if(limit_err != 0) {
			if(invite == NULL) {
				/* Scan invite list if we didn't already (non +i channel). */
				OP_DLINK_FOREACH(invite, source_p->user->invited.head) {
					if(invite->data == chptr)
						break;
				}
			}
			if(invite == NULL)
				moduledata.approved = limit_err;
		}
	} while(false);

	call_hook(h_can_join, &moduledata);
	return moduledata.approved;
}

/* -------------------------------------------------------------------------
 * Send permission check
 * ---------------------------------------------------------------------- */

/*
 * can_send - determine whether `source_p` may send to `chptr`.
 *
 * Checks ban cache, quiet cache, +m, +n, resv.  Ops/voice always win.
 * The h_can_send hook allows modules (e.g. oper godmode) to override.
 *
 * Returns CAN_SEND_OPV, CAN_SEND_NONOP, or CAN_SEND_NO.
 */
int
can_send(struct Channel *chptr, struct Client *source_p, struct membership *msptr)
{
	hook_data_channel_approval moduledata = {
		.approved = CAN_SEND_NONOP,
		.dir      = MODE_QUERY,
	};

	/* Servers and services always get full send permission. */
	if(IsServer(source_p) || IsService(source_p))
		return CAN_SEND_OPV;

	/* RESV channels block non-exempt, non-oper local clients. */
	if(MyClient(source_p) && hash_find_resv(chptr->chname) &&
	   !IsOper(source_p) && !IsExemptResv(source_p))
		moduledata.approved = CAN_SEND_NO;

	/* Resolve membership if not supplied by the caller. */
	if(msptr == NULL) {
		msptr = find_channel_membership(chptr, source_p);
		if(msptr == NULL) {
			/* Non-member: check +m (moderated) and +n (no ext. msgs). */
			if(chptr->mode.mode & (MODE_NOPRIVMSGS | MODE_MODERATED))
				moduledata.approved = CAN_SEND_NO;
			else
				moduledata.approved = CAN_SEND_NONOP;
			return moduledata.approved;
		}
	}

	/* +m blocks everyone without op/voice. */
	if(chptr->mode.mode & MODE_MODERATED)
		moduledata.approved = CAN_SEND_NO;

	if(MyClient(source_p)) {
		/* Ban check: use cache if stamp is current, else recompute. */
		if(msptr->bants == chptr->bants) {
			if(can_send_banned(msptr))
				moduledata.approved = CAN_SEND_NO;
		} else if(is_banned(chptr, source_p, msptr, NULL, NULL) == CHFL_BAN) {
			moduledata.approved = CAN_SEND_NO;
		}

		/* Quiet check: same cache pattern. */
		if(msptr->qbants == chptr->bants) {
			if(can_send_quieted(msptr))
				moduledata.approved = CAN_SEND_NO;
		} else if(is_quieted(chptr, source_p, msptr) == CHFL_QUIET) {
			moduledata.approved = CAN_SEND_NO;
		}
	}

	/* Ops/voiced members always win over +m/ban. */
	if(is_chanop_voiced(msptr))
		moduledata.approved = CAN_SEND_OPV;

	moduledata.client  = source_p;
	moduledata.chptr   = msptr->chptr;
	moduledata.msptr   = msptr;
	moduledata.target  = NULL;
	moduledata.dir     = (moduledata.approved == CAN_SEND_NO) ? MODE_ADD : MODE_QUERY;

	call_hook(h_can_send, &moduledata);
	return moduledata.approved;
}

/* -------------------------------------------------------------------------
 * Flood control
 * ---------------------------------------------------------------------- */

/*
 * flood_attack_channel - leaky-bucket flood detector for channel messages.
 *
 * p_or_n: 0 = PRIVMSG, 1 = NOTICE (NOTICEs must not trigger auto-replies).
 * Returns true if the channel is under a flood attack and the message should
 * be suppressed.
 */
bool
flood_attack_channel(int p_or_n, struct Client *source_p, struct Channel *chptr)
{
	if(!GlobalSetOptions.floodcount || !MyClient(source_p))
		return false;

	/* IRC operators and admins are never throttled by channel flood detection */
	if(IsOper(source_p))
		return false;

	time_t now = op_current_time();

	/* Decay the counter by the number of elapsed seconds. */
	if(chptr->first_received_message_time + 1 < now) {
		int delta = (int)(now - chptr->first_received_message_time);
		chptr->received_number_of_privmsgs -= delta;
		chptr->first_received_message_time  = now;
		if(chptr->received_number_of_privmsgs <= 0) {
			chptr->received_number_of_privmsgs = 0;
			chptr->flood_noticed = 0;
		}
	}

	/* Threshold exceeded — this channel is flooding. */
	if(chptr->received_number_of_privmsgs >= GlobalSetOptions.floodcount ||
	   chptr->flood_noticed) {
		if(!chptr->flood_noticed) {
			sendto_realops_snomask(SNO_BOTS,
					       *chptr->chname == '&' ? L_ALL : L_NETWIDE,
					       "Possible Flooder %s[%s@%s] on %s target: %s",
					       source_p->name, source_p->username,
					       source_p->orighost,
					       source_p->servptr->name, chptr->chname);
			chptr->flood_noticed = 1;
			chptr->received_number_of_privmsgs += 2; /* penalty */
		}

		/* Notify the sender (PRIVMSG only — no auto-reply to NOTICE). */
		if(p_or_n != 1)
			sendto_one(source_p,
				   ":%s NOTICE %s :*** Message to %s throttled due to flooding",
				   me.name, source_p->name, chptr->chname);
		return true;
	}

	chptr->received_number_of_privmsgs++;
	return false;
}

/* -------------------------------------------------------------------------
 * Nick-change ban check
 * ---------------------------------------------------------------------- */

/*
 * find_bannickchange_channel - return the first channel that would ban
 * `client_p` after a nick change, or NULL if none.
 *
 * Only checks op/voice-less memberships; ops are assumed to know what they're
 * doing.  Uses the ban cache where possible.
 */
struct Channel *
find_bannickchange_channel(struct Client *client_p)
{
	if(!MyClient(client_p))
		return NULL;

	struct matchset ms;
	matchset_for_client(client_p, &ms);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, client_p->user->channel.head) {
		struct membership *msptr = ptr->data;
		struct Channel    *chptr = msptr->chptr;

		if(is_chanop_voiced(msptr))
			continue;

		if(msptr->bants == chptr->bants) {
			if(can_send_banned(msptr))
				return chptr;
		} else if(is_banned(chptr, client_p, msptr, &ms, NULL) == CHFL_BAN) {
			return chptr;
		}
	}

	return NULL;
}

/* -------------------------------------------------------------------------
 * Spambot detection
 * ---------------------------------------------------------------------- */

/*
 * check_spambot_warning - track rapid join/part cycles and warn opers.
 *
 * Called on JOIN (name != NULL) and PART/QUIT (name == NULL).
 * Maintains per-client counters that decay over JOIN_LEAVE_COUNT_EXPIRE_TIME.
 * When the counter hits GlobalSetOptions.spam_num the client is flagged;
 * opers are notified at most once every OPER_SPAM_COUNTDOWN joins.
 */
void
check_spambot_warning(struct Client *source_p, const char *name)
{
	struct LocalUser *lc = source_p->localClient;
	time_t              now = op_current_time();

	/* Already flagged as a potential spambot. */
	if(GlobalSetOptions.spam_num &&
	   lc->join_leave_count >= GlobalSetOptions.spam_num) {
		if(lc->oper_warn_count_down > 0)
			lc->oper_warn_count_down--;

		if(lc->oper_warn_count_down == 0 && name != NULL) {
			sendto_realops_snomask(SNO_BOTS, L_NETWIDE,
					       "User %s (%s@%s) trying to join %s is a possible spambot",
					       source_p->name,
					       source_p->username,
					       source_p->orighost, name);
			lc->oper_warn_count_down = OPER_SPAM_COUNTDOWN;
		}
		return;
	}

	/* Below threshold: update join/leave counters. */
	int t_delta = (int)(now - lc->last_leave_time);

	if(t_delta > JOIN_LEAVE_COUNT_EXPIRE_TIME) {
		/* Enough time elapsed — decay the rapid-cycle counter. */
		if(name == NULL) { /* on PART/QUIT */
			int decay = t_delta / JOIN_LEAVE_COUNT_EXPIRE_TIME;
			if(decay >= lc->join_leave_count)
				lc->join_leave_count = 0;
			else
				lc->join_leave_count -= decay;
		}
	} else if(now - lc->last_join_time < GlobalSetOptions.spam_time) {
		/* Rapid join→part within spam_time window: increment counter. */
		lc->join_leave_count++;
	}

	if(name != NULL)
		lc->last_join_time  = now;
	else
		lc->last_leave_time = now;
}


/* -------------------------------------------------------------------------
 * Topic management
 * ---------------------------------------------------------------------- */

void
set_channel_topic(struct Channel *chptr, const char *topic,
		  const char *topic_info, time_t topicts)
{
	if(*topic) {
		if(chptr->topic == NULL)
			allocate_topic(chptr);
		op_strlcpy(chptr->topic,      topic,      TOPICLEN + 1);
		op_strlcpy(chptr->topic_info, topic_info, USERHOST_REPLYLEN);
		chptr->topic_time = topicts;
	} else {
		if(chptr->topic != NULL)
			free_topic(chptr);
		chptr->topic_time = 0;
	}
}

/* -------------------------------------------------------------------------
 * NAMES reply
 * ---------------------------------------------------------------------- */

/* Return "=", "@", or "*" for LIST/NAMES visibility marker. */
static const char *
channel_pub_or_secret(struct Channel *chptr)
{
	if(PubChannel(chptr))    return "=";
	if(SecretChannel(chptr)) return "@";
	return "*";
}

/*
 * channel_member_names - send RPL_NAMREPLY lines to `client_p`.
 *
 * Builds the NAMES output in lbuf, flushing when it would overflow.
 * Respects:
 *   - +i: invisible non-members are hidden
 *   - +x (auditorium): non-ops only see ops and themselves
 *   - CLICAP_USERHOST_IN_NAMES: includes nick!user@host
 *   - CLICAP_MULTI_PREFIX: all status prefixes, not just the highest
 */
void
channel_member_names(struct Channel *chptr, struct Client *client_p,
		     int show_eon)
{
	if(!ShowChannel(client_p, chptr))
		goto end_of_names;

	const bool is_member = IsMember(client_p, chptr) != 0;
	/* NAMESX (PROTOCTL) and multi-prefix (CAP) are equivalent: both request
	 * all status prefixes per member rather than just the highest. */
	const bool multi_pfx = IsCapable(client_p, CLICAP_MULTI_PREFIX) != 0
	                       || IsNAMESX(client_p) != 0;
	const bool uhnames   = IsCapable(client_p, CLICAP_USERHOST_IN_NAMES) != 0;

	/* Auditorium: non-op members only see ops and themselves. */
	bool auditorium = false;
	if(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x'])) {
		struct membership *my_msptr = find_channel_membership(chptr, client_p);
		if(my_msptr != NULL && !is_chanop_voiced(my_msptr))
			auditorium = true;
	}

	char lbuf[BUFSIZE];
	int mlen = snprintf(lbuf, sizeof(lbuf), form_str(RPL_NAMREPLY),
			    me.name, client_p->name,
			    channel_pub_or_secret(chptr), chptr->chname);
	int cur_len = mlen;
	char *t = lbuf + mlen;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, chptr->members.head) {
		struct membership *msptr   = ptr->data;
		struct Client     *target_p = msptr->client_p;

		if(IsInvisible(target_p) && !is_member)
			continue;
		if(auditorium && !is_chanop_voiced(msptr) && target_p != client_p)
			continue;

		const char *status = find_channel_status(msptr, multi_pfx);
		int tlen;

		if(uhnames) {
			/* Flush if the next entry would overflow. */
			size_t needed = strlen(status) + strlen(target_p->name)
				+ 1 /* ! */ + strlen(target_p->username)
				+ 1 /* @ */ + strlen(target_p->host)
				+ 1 /* ' ' */;
			if((size_t)cur_len + needed >= BUFSIZE - 1) {
				*(t - 1) = '\0';
				sendto_one(client_p, "%s", lbuf);
				cur_len = mlen;
				t = lbuf + mlen;
			}
			tlen = snprintf(t, (size_t)(lbuf + sizeof(lbuf) - t),
					"%s%s!%s@%s ", status,
					target_p->name, target_p->username,
					target_p->host);
		} else {
			size_t needed = strlen(status) + strlen(target_p->name) + 1;
			if((size_t)cur_len + needed >= BUFSIZE - 1) {
				*(t - 1) = '\0';
				sendto_one(client_p, "%s", lbuf);
				cur_len = mlen;
				t = lbuf + mlen;
			}
			tlen = snprintf(t, (size_t)(lbuf + sizeof(lbuf) - t),
					"%s%s ", status, target_p->name);
		}

		cur_len += tlen;
		t       += tlen;
	}

	/* Flush only if we wrote at least one entry. */
	if(cur_len != mlen) {
		*(t - 1) = '\0';
		sendto_one(client_p, "%s", lbuf);
	}

end_of_names:
	if(show_eon)
		sendto_one(client_p, form_str(RPL_ENDOFNAMES),
			   me.name, client_p->name, chptr->chname);
}

/* -------------------------------------------------------------------------
 * Mode serialisation
 * ---------------------------------------------------------------------- */

/*
 * channel_modes - return a string of the channel's current mode and params.
 *
 * NOTE: returns a pointer to an internal static buffer — valid only until the
 * next call to this function.  Callers must not store the pointer.
 *
 * Hidden modes (chm_hidden) are omitted unless the client has auspex.
 * Parameter values (+k, +l, +j, +y) are shown only to members and servers.
 */
const char *
channel_modes(struct Channel *chptr, struct Client *client_p)
{
	/* Returned pointer — lives until next call. */
	static char final[BUFSIZE];

	char modes[BUFSIZE];
	char params[BUFSIZE];
	char *mp = modes;
	char *pp = params;

	*mp++ = '+';
	*pp   = '\0';

	/* Whether to include parameter values. */
	const bool show_params = !IsClient(client_p) || IsMember(client_p, chptr);

	for(int i = 0; i < 256; i++) {
		if(chmode_table[i].set_func == chm_hidden &&
		   (!HasPrivilege(client_p, "auspex") || !IsClient(client_p)))
			continue;
		if(chptr->mode.mode & chmode_flags[i])
			*mp++ = (char)i;
	}

	if(chptr->mode.limit) {
		*mp++ = 'l';
		if(show_params)
			pp += snprintf(pp, (size_t)(params + sizeof(params) - pp),
				       " %d", chptr->mode.limit);
	}
	if(*chptr->mode.key) {
		*mp++ = 'k';
		if(show_params)
			pp += snprintf(pp, (size_t)(params + sizeof(params) - pp),
				       " %s", chptr->mode.key);
	}
	if(chptr->mode.join_num) {
		*mp++ = 'j';
		if(show_params)
			pp += snprintf(pp, (size_t)(params + sizeof(params) - pp),
				       " %d:%d",
				       chptr->mode.join_num, chptr->mode.join_time);
	}
	if(*chptr->mode.forward &&
	   (ConfigChannel.use_forward || !IsClient(client_p))) {
		*mp++ = 'y';
		if(show_params)
			pp += snprintf(pp, (size_t)(params + sizeof(params) - pp),
				       " %s", chptr->mode.forward);
	}

	*mp = '\0';
	op_strlcpy(final, modes,   sizeof final);
	op_strlcat(final, params,  sizeof final);
	return final;
}

/*
 * send_cap_mode_changes - relay mode changes to all linked servers.
 *
 * Builds TS6 TMODE lines in modebuf/parabuf, flushing when either the
 * parameter count reaches MAXMODEPARAMSSERV or the line would overflow.
 */
void
send_cap_mode_changes(struct Client *client_p, struct Client *source_p,
		      struct Channel *chptr,
		      struct ChModeChange mode_changes[], int mode_count)
{
	char modebuf[BUFSIZE];
	char parabuf[BUFSIZE];

	parabuf[0] = '\0';
	char *pbuf = parabuf;
	int   pbl  = 0;
	int   dir  = MODE_QUERY;
	int   nc   = 0; /* mode-letter count in current packet */
	int   mc   = 0; /* parameter count in current packet */

	int preflen = snprintf(modebuf, sizeof(modebuf), ":%s TMODE %ld %s ",
			       use_id(source_p), (long)chptr->channelts,
			       chptr->chname);
	int mbl = preflen;

	for(int i = 0; i < mode_count; i++) {
		if(mode_changes[i].letter == 0)
			continue;

		const char *arg = !EmptyString(mode_changes[i].id)
			? mode_changes[i].id
			: mode_changes[i].arg;

		int arglen = 0;
		if(arg) {
			arglen = (int)strlen(arg);
			if(arglen > MODEBUFLEN - 5)
				continue; /* arg too long, skip */
		}

		/* Flush if adding this arg would overflow. */
		if(arg && (mc == MAXMODEPARAMSSERV ||
			   mbl + pbl + arglen + 4 > BUFSIZE - 3)) {
			if(nc != 0)
				sendto_server(client_p, chptr, NOCAPS, NOCAPS,
					      "%s %s", modebuf, parabuf);
			nc = mc = pbl = 0;
			mbl = preflen;
			pbuf = parabuf;
			parabuf[0] = '\0';
			dir = MODE_QUERY;
		}

		if(dir != mode_changes[i].dir) {
			modebuf[mbl++] = (mode_changes[i].dir == MODE_ADD) ? '+' : '-';
			dir = mode_changes[i].dir;
		}

		modebuf[mbl++] = mode_changes[i].letter;
		modebuf[mbl]   = '\0';
		nc++;

		if(arg != NULL) {
			int len = snprintf(pbuf,
					   (size_t)(parabuf + sizeof(parabuf) - pbuf),
					   "%s ", arg);
			pbuf += len;
			pbl  += len;
			mc++;
		}
	}

	/* Trim the trailing space from parabuf. */
	if(pbl > 0 && parabuf[pbl - 1] == ' ')
		parabuf[pbl - 1] = '\0';

	if(nc != 0)
		sendto_server(client_p, chptr, NOCAPS, NOCAPS,
			      "%s %s", modebuf, parabuf);
}

/* -------------------------------------------------------------------------
 * Timed ban expiry
 * ---------------------------------------------------------------------- */

/*
 * expire_channel_bans - periodic reaper for timed ($t:) channel bans.
 *
 * Iterates every channel's ban, exception, invex, and quiet lists.  For
 * each entry whose expire_at is set and in the past, the ban is removed
 * and a MODE -b/e/I/Z is broadcast to local members and propagated to
 * linked servers via TMODE.
 *
 * Registered at startup (init_channels) and called every 60 seconds.
 */
void
expire_channel_bans(void *unused)
{
	(void)unused;

	static const struct {
		size_t   list_off;   /* offsetof(Channel, banlist/exceptlist/...) */
		long     mode_type;  /* CHFL_BAN etc. */
		char     mode_char;  /* 'b', 'e', 'I', 'Z' */
	} lists[] = {
		{ offsetof(struct Channel, banlist),    CHFL_BAN,       'b' },
		{ offsetof(struct Channel, exceptlist), CHFL_EXCEPTION, 'e' },
		{ offsetof(struct Channel, invexlist),  CHFL_INVEX,     'I' },
		{ offsetof(struct Channel, quietlist),  CHFL_QUIET,     'Z' },
	};

	op_dlink_node *cptr, *cnext;
	time_t now = op_current_time();

	OP_DLINK_FOREACH_SAFE(cptr, cnext, global_channel_list.head)
	{
		struct Channel *chptr = cptr->data;

		for(size_t li = 0; li < sizeof(lists)/sizeof(lists[0]); li++)
		{
			op_dlink_list *list =
				(op_dlink_list *)((char *)chptr + lists[li].list_off);
			op_dlink_node *bptr, *bnext;

			OP_DLINK_FOREACH_SAFE(bptr, bnext, list->head)
			{
				struct Ban *ban = bptr->data;

				if(ban->expire_at == 0 || now < ban->expire_at)
					continue;

				/* Remove from list and invalidate ban cache. */
				op_dlinkDelete(&ban->node, list);
				if(lists[li].mode_type == CHFL_BAN ||
				   lists[li].mode_type == CHFL_EXCEPTION ||
				   lists[li].mode_type == CHFL_QUIET)
					chptr->bants++;

				/* Build the full display string (includes $forward if set). */
				char banstr[BANLEN];
				if(ban->forward)
					snprintf(banstr, sizeof(banstr), "%s$%s",
						 ban->banstr, ban->forward);
				else
					op_strlcpy(banstr, ban->banstr, sizeof(banstr));

				/* Broadcast to local channel members. */
				sendto_channel_local(&me, ALL_MEMBERS, chptr,
						     ":%s MODE %s -%c %s",
						     me.name, chptr->chname,
						     lists[li].mode_char, banstr);

				/* Propagate to linked servers via TMODE. */
				sendto_server(NULL, chptr, NOCAPS, NOCAPS,
					      ":%s TMODE %ld %s -%c %s",
					      me.id, (long)chptr->channelts,
					      chptr->chname,
					      lists[li].mode_char, banstr);

				free_ban(ban);
			}
		}

		/* Reap expired $t: entries from the access_list
		 * (VOICE/HOST/OWNER entries stored by the ACCESS command).
		 * These are not in a mode list, so they must be reaped here. */
		{
			op_dlink_node *aptr, *anext;
			OP_DLINK_FOREACH_SAFE(aptr, anext, chptr->access_list.head)
			{
				struct AccessEntry *ae = aptr->data;

				if(strncasecmp(ae->mask, "$t:", 3) != 0)
					continue;

				char *ep;
				unsigned long ts = strtoul(ae->mask + 3, &ep, 10);
				if(ts == 0 || ep == ae->mask + 3 || *ep != ':')
					continue;

				if(now < (time_t)ts)
					continue;

				/* Save before freeing. */
				char saved_mask[BANLEN + 1];
				long saved_when = (long)ae->when;
				op_strlcpy(saved_mask, ae->mask, sizeof(saved_mask));

				/* Propagate deletion to linked servers via TACCESS
				 * (empty level field signals a deletion). */
				sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
					":%s TACCESS %s %ld %ld %s :",
					me.id, chptr->chname,
					(long)chptr->channelts,
					saved_when, saved_mask);

				channel_access_delete(chptr, saved_mask);
			}
		}
	}
}

/* -------------------------------------------------------------------------
 * RESV force-part
 * ---------------------------------------------------------------------- */

/*
 * resv_chan_forcepart - PART all non-exempt local members from a newly-RESV'd
 * channel and notify them with a reason.
 */
void
resv_chan_forcepart(const char *name, const char *reason, int temp_time)
{
	if(!ConfigChannel.resv_forcepart)
		return;

	struct Channel *chptr = find_channel(name);
	if(chptr == NULL)
		return;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->locmembers.head) {
		struct membership *msptr   = ptr->data;
		struct Client     *target_p = msptr->client_p;

		if(IsExemptResv(target_p))
			continue;

		sendto_server(target_p, chptr, CAP_TS6, NOCAPS,
			      ":%s PART %s", target_p->id, chptr->chname);

		sendto_channel_local(target_p, ALL_MEMBERS, chptr,
				     ":%s!%s@%s PART %s :%s",
				     target_p->name, target_p->username,
				     target_p->host, chptr->chname, target_p->name);

		remove_user_from_channel(msptr);

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Forced PART for %s!%s@%s from %s (%s)",
				       target_p->name, target_p->username,
				       target_p->host, name, reason);

		if(temp_time > 0)
			sendto_one_notice(target_p,
					  ":*** Channel %s is temporarily unavailable on this server.",
					  name);
		else
			sendto_one_notice(target_p,
					  ":*** Channel %s is no longer available on this server.",
					  name);
	}
}
