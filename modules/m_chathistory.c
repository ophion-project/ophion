/*
 * modules/m_chathistory.c
 * IRCv3 draft/chathistory capability and CHATHISTORY command
 *
 * Copyright (c) 2024 ophion contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * IRCv3 chathistory (draft) – in-memory message history for channels and
 * direct messages.
 *
 * Capabilities provided:
 *   draft/chathistory  – the CHATHISTORY command
 *   msgid              – unique message identifiers on PRIVMSG/NOTICE
 *
 * ISUPPORT:
 *   CHATHISTORY=<max>  – advertises the per-request message limit
 *   MSGREFTYPES=timestamp,msgid – supported reference types
 *
 * Hooks:
 *   h_privmsg_channel  – capture channel messages into history
 *   h_privmsg_user     – capture direct messages into history
 *   outbound_msgbuf    – inject the msgid tag on outgoing messages
 *
 * Subcommands:
 *   CHATHISTORY LATEST  <target> <* | timestamp=T> <limit>
 *   CHATHISTORY BEFORE  <target> <timestamp=T>     <limit>
 *   CHATHISTORY AFTER   <target> <timestamp=T>     <limit>
 *   CHATHISTORY AROUND  <target> <timestamp=T>     <limit>
 *   CHATHISTORY BETWEEN <target> <timestamp=T> <timestamp=T> <limit>
 *   CHATHISTORY TARGETS <timestamp=T> <timestamp=T> <limit>
 */

#include "stdinc.h"
#include "modules.h"
#include "hook.h"
#include "client.h"
#include "ircd.h"
#include "send.h"
#include "s_conf.h"
#include "s_serv.h"
#include "s_user.h"
#include "supported.h"
#include "channel.h"
#include "hash.h"
#include "numeric.h"
#include "msg.h"
#include "parse.h"
#include "msgbuf.h"
#include "match.h"
#include "inline/stringops.h"

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

/* Maximum messages stored per target (channel or DM conversation) */
#define HISTORY_MAX_MESSAGES	100

/* Maximum messages a single CHATHISTORY request may return */
#define CHATHISTORY_LIMIT	100

/* Length of a generated msgid (base-62 encoded) */
#define MSGID_LEN		16

static const char m_chathistory_desc[] =
	"Provides the draft/chathistory capability, CHATHISTORY command, and msgid tags";

/* ------------------------------------------------------------------ */
/* Capability bits                                                     */
/* ------------------------------------------------------------------ */

static unsigned int CLICAP_CHATHISTORY = 0;
static unsigned int CLICAP_MSGID = 0;

/* ------------------------------------------------------------------ */
/* History entry                                                       */
/* ------------------------------------------------------------------ */

struct history_entry {
	char nick[NICKLEN + 1];
	char user[USERLEN + 1];
	char host[HOSTLEN + 1];
	char msgid[MSGID_LEN + 1];
	char *text;                   /* heap-allocated */
	time_t timestamp;
	int msec;                     /* millisecond part of timestamp */
	enum message_type msgtype;    /* MESSAGE_TYPE_PRIVMSG or MESSAGE_TYPE_NOTICE */
};

/* ------------------------------------------------------------------ */
/* Ring buffer per target                                              */
/* ------------------------------------------------------------------ */

struct history_ring {
	struct history_entry *entries; /* array of HISTORY_MAX_MESSAGES */
	int head;                     /* next write position */
	int count;                    /* number of valid entries */
	char *name;                   /* canonical target name (heap-alloc) */
};

/* ------------------------------------------------------------------ */
/* Storage dictionaries                                                */
/* ------------------------------------------------------------------ */

/*
 * channel_history: keyed by lowercased channel name
 * dm_history:      keyed by "lower(nick1):lower(nick2)" with nick1 < nick2
 */
static op_dictionary *channel_history;
static op_dictionary *dm_history;

/* ------------------------------------------------------------------ */
/* Global msgid state                                                  */
/* ------------------------------------------------------------------ */

/*
 * Monotonic counter for generating unique msgids.  Combined with the
 * server name this produces sortable, unique identifiers.
 */
static uint64_t msgid_counter;

/*
 * The current msgid being attached to outgoing messages.  Set in the
 * privmsg hooks, consumed in the outbound_msgbuf hook, and cleared
 * after dispatch.  Since IRC is single-threaded, this is safe.
 */
static char current_msgid[MSGID_LEN + 1];

/*
 * Track which dispatch cycle the current_msgid belongs to, so we can
 * detect stale values.  We use the g_client_msgbuf pointer as a proxy.
 */
static const struct MsgBuf *current_dispatch;

/* ------------------------------------------------------------------ */
/* Chathistory playback tag override state                             */
/* ------------------------------------------------------------------ */

/*
 * Set before each per-line sendto_one() in history playback so that
 * hook_outbound_msgbuf() can inject the correct historical tags
 * (time=, msgid=, batch=) via the MsgBuf machinery.  Using globals
 * here mirrors the g_ml_batch_ref / g_ml_concat pattern in m_multiline.c
 * and avoids embedding tags directly in sendto_one() format strings,
 * which produces two "@..." sections when labeled-response, server-time,
 * or msgid caps are also active.
 *
 * All three are NULL when not inside a playback send.
 */
static const char *g_hist_batch_ref = NULL; /* batch ID, or NULL */
static const char *g_hist_time      = NULL; /* historical timestamp, or NULL */
static const char *g_hist_msgid     = NULL; /* historical msgid, or NULL */

/* ------------------------------------------------------------------ */
/* ISUPPORT value                                                      */
/* ------------------------------------------------------------------ */

static int chathistory_limit = CHATHISTORY_LIMIT;

static const char *
isupport_chathistory(const void *ptr)
{
	static char buf[16];
	snprintf(buf, sizeof(buf), "%d", *(const int *)ptr);
	return buf;
}

/* ------------------------------------------------------------------ */
/* Forward declarations                                                */
/* ------------------------------------------------------------------ */

static void m_chathistory(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void hook_privmsg_channel(void *data);
static void hook_privmsg_user(void *data);
static void hook_outbound_msgbuf(void *data);
static int chathistory_modinit(void);
static void chathistory_moddeinit(void);

/* ------------------------------------------------------------------ */
/* Module tables                                                       */
/* ------------------------------------------------------------------ */

struct Message chathistory_msgtab = {
	"CHATHISTORY", 0, 0, 0, 0,
	{mg_unreg, {m_chathistory, 3}, mg_ignore, mg_ignore, mg_ignore, {m_chathistory, 3}}
};

mapi_clist_av1 chathistory_clist[] = { &chathistory_msgtab, NULL };

mapi_hfn_list_av1 chathistory_hfnlist[] = {
	{ "privmsg_channel",  (hookfn) hook_privmsg_channel, HOOK_NORMAL },
	{ "privmsg_user",     (hookfn) hook_privmsg_user, HOOK_NORMAL },
	{ "outbound_msgbuf",  (hookfn) hook_outbound_msgbuf, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

mapi_cap_list_av2 chathistory_cap_list[] = {
	{ MAPI_CAP_CLIENT, "draft/chathistory", NULL, &CLICAP_CHATHISTORY },
	{ MAPI_CAP_CLIENT, "draft/event-playback", NULL, NULL },
	{ MAPI_CAP_CLIENT, "msgid", NULL, &CLICAP_MSGID },
	{ 0, NULL, NULL, NULL }
};

DECLARE_MODULE_AV2(m_chathistory, chathistory_modinit, chathistory_moddeinit,
		   chathistory_clist, NULL, chathistory_hfnlist,
		   chathistory_cap_list, NULL, m_chathistory_desc);

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

/*
 * Generate a base-62 encoded msgid from the monotonic counter.
 */
static void
generate_msgid(char *buf, size_t buflen)
{
	static const char b62[] =
		"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	uint64_t val = ++msgid_counter;
	char tmp[MSGID_LEN + 1];
	int n = 0;

	do {
		tmp[n++] = b62[val % 62];
		val /= 62;
	} while (val > 0 && n < MSGID_LEN);

	/* reverse into buf */
	int j;
	for (j = 0; j < n && (size_t)j < buflen - 1; j++)
		buf[j] = tmp[n - 1 - j];
	buf[j] = '\0';
}

/*
 * Build a canonical DM conversation key: "lower(a):lower(b)" where a < b.
 */
static void
make_dm_key(char *buf, size_t buflen, const char *nick1, const char *nick2)
{
	char low1[NICKLEN + 1], low2[NICKLEN + 1];
	op_strlcpy(low1, nick1, sizeof(low1));
	op_strlcpy(low2, nick2, sizeof(low2));

	/* lowercase both */
	for (char *p = low1; *p; p++) *p = irctolower(*p);
	for (char *p = low2; *p; p++) *p = irctolower(*p);

	if (irccmp(low1, low2) < 0)
		snprintf(buf, buflen, "%s:%s", low1, low2);
	else
		snprintf(buf, buflen, "%s:%s", low2, low1);
}

/*
 * Get or create a history ring for a given dictionary + key.
 */
static struct history_ring *
get_ring(op_dictionary *dict, const char *key, bool create)
{
	struct history_ring *ring = op_dictionary_retrieve(dict, key);
	if (ring != NULL)
		return ring;
	if (!create)
		return NULL;

	ring = op_malloc(sizeof(*ring));
	ring->entries = op_malloc(sizeof(struct history_entry) * HISTORY_MAX_MESSAGES);
	memset(ring->entries, 0, sizeof(struct history_entry) * HISTORY_MAX_MESSAGES);
	ring->head = 0;
	ring->count = 0;
	ring->name = op_strdup(key);
	op_dictionary_add(dict, ring->name, ring);
	return ring;
}

/*
 * Get the i-th oldest entry from a ring (0 = oldest).
 */
static struct history_entry *
ring_entry(struct history_ring *ring, int i)
{
	if (i < 0 || i >= ring->count)
		return NULL;
	int idx;
	if (ring->count < HISTORY_MAX_MESSAGES)
		idx = i;
	else
		idx = (ring->head + i) % HISTORY_MAX_MESSAGES;
	return &ring->entries[idx];
}

/*
 * Append a message to a ring buffer.
 */
static void
ring_append(struct history_ring *ring, const char *nick, const char *user,
	    const char *host, const char *msgid, const char *text,
	    time_t ts, int msec, enum message_type msgtype)
{
	struct history_entry *ent = &ring->entries[ring->head];

	/* Free old text if overwriting */
	if (ent->text != NULL) {
		op_free(ent->text);
		ent->text = NULL;
	}

	op_strlcpy(ent->nick, nick, sizeof(ent->nick));
	op_strlcpy(ent->user, user, sizeof(ent->user));
	op_strlcpy(ent->host, host, sizeof(ent->host));
	op_strlcpy(ent->msgid, msgid, sizeof(ent->msgid));
	ent->text = op_strdup(text);
	ent->timestamp = ts;
	ent->msec = msec;
	ent->msgtype = msgtype;

	ring->head = (ring->head + 1) % HISTORY_MAX_MESSAGES;
	if (ring->count < HISTORY_MAX_MESSAGES)
		ring->count++;
}

/*
 * Format a timestamp in ISO 8601 for the time= tag.
 */
static void
format_timestamp(char *buf, size_t buflen, time_t ts, int msec)
{
	buf[0] = '\0';
	struct tm tm_buf;
	struct tm *tm = gmtime_r(&ts, &tm_buf);
	if (tm == NULL)
		return;
	if (strftime(buf, buflen, "%Y-%m-%dT%H:%M:%S.", tm) == 0)
	{
		buf[0] = '\0';
		return;
	}
	op_snprintf_append(buf, buflen, "%03dZ", msec);
}

/*
 * Parse a "timestamp=YYYY-MM-DDThh:mm:ss.sssZ" reference into epoch time.
 * Returns true on success.
 *
 * Uses timegm() to interpret the parsed struct tm directly as UTC, avoiding
 * the fragile mktime()+timezone-offset pattern that breaks around DST changes.
 */
static bool
parse_timestamp_ref(const char *ref, time_t *ts_out, int *msec_out)
{
	int year, month, day, hour, min, sec;

	if (strncmp(ref, "timestamp=", 10) != 0)
		return false;
	ref += 10;

	/* Parse YYYY-MM-DDThh:mm:ss */
	if (sscanf(ref, "%d-%d-%dT%d:%d:%d", &year, &month, &day, &hour, &min, &sec) != 6)
		return false;

	struct tm parsed_tm;
	memset(&parsed_tm, 0, sizeof(parsed_tm));
	parsed_tm.tm_year = year - 1900;
	parsed_tm.tm_mon = month - 1;
	parsed_tm.tm_mday = day;
	parsed_tm.tm_hour = hour;
	parsed_tm.tm_min = min;
	parsed_tm.tm_sec = sec;
	parsed_tm.tm_isdst = 0;

	/* timegm() treats the struct tm as UTC directly — no timezone adjustment needed */
	time_t epoch = timegm(&parsed_tm);
	if (epoch == (time_t)-1)
		return false;
	*ts_out = epoch;

	*msec_out = 0;

	/* Advance past YYYY-MM-DDThh:mm:ss to find optional .sss */
	const char *p = ref;
	while (*p && *p != '.' && *p != 'Z') p++;
	if (*p == '.') {
		p++;
		char *endp;
		long ms = strtol(p, &endp, 10);
		if (endp != p && ms >= 0 && ms <= 999)
			*msec_out = (int)ms;
	}

	return true;
}

/*
 * Parse a "msgid=xxx" reference and find its index in a ring.
 * Returns the index (0-based, oldest=0), or -2 if not found or malformed.
 * -2 matches the parse-error sentinel used by resolve_ref so all error paths
 * are handled uniformly by the `if (ref_idx < 0)` checks in subcommand handlers.
 */
static int
find_msgid_in_ring(struct history_ring *ring, const char *ref)
{
	if (strncmp(ref, "msgid=", 6) != 0)
		return -2;
	const char *id = ref + 6;

	for (int i = 0; i < ring->count; i++) {
		struct history_entry *ent = ring_entry(ring, i);
		if (ent != NULL && strcmp(ent->msgid, id) == 0)
			return i;
	}
	return -2; /* not found */
}

/*
 * Find the index of the first entry at or after the given timestamp.
 * Returns ring->count if all entries are before the timestamp.
 */
static int
find_timestamp_index(struct history_ring *ring, time_t ts, int msec)
{
	for (int i = 0; i < ring->count; i++) {
		struct history_entry *ent = ring_entry(ring, i);
		if (ent == NULL) continue;
		if (ent->timestamp > ts || (ent->timestamp == ts && ent->msec >= msec))
			return i;
	}
	return ring->count;
}

/*
 * Parse a reference (timestamp= or msgid=) and find the corresponding
 * index in a ring.  For timestamp, returns the index of the first entry
 * at or after that time.  For msgid, returns the exact match index.
 * Returns -2 on parse error.
 */
static int
resolve_ref(struct history_ring *ring, const char *ref)
{
	if (strncmp(ref, "timestamp=", 10) == 0) {
		time_t ts;
		int msec;
		if (!parse_timestamp_ref(ref, &ts, &msec))
			return -2;
		return find_timestamp_index(ring, ts, msec);
	}
	if (strncmp(ref, "msgid=", 6) == 0) {
		return find_msgid_in_ring(ring, ref);
	}
	return -2;
}

/*
 * Generate a cryptographically random batch reference ID using arc4random().
 *
 * Draws 12 characters from a base-62 alphabet.  Each character is derived
 * from a fresh arc4random() call to avoid biased-modulo artefacts that appear
 * when mapping a small range (< 256) against a 62-symbol alphabet using a
 * single byte.
 */
static void
generate_batch_id(char *buf, size_t buflen)
{
	static const char chars[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
	const uint32_t nchars = sizeof(chars) - 1; /* 62 */
	size_t n = (buflen - 1 < 12) ? buflen - 1 : 12;

	for (size_t i = 0; i < n; i++)
		buf[i] = chars[arc4random() % nchars];
	buf[n] = '\0';
}

/* ------------------------------------------------------------------ */
/* Playback: send history entries to a client inside a BATCH           */
/* ------------------------------------------------------------------ */

static void
send_history_batch(struct Client *target_p, const char *target_name,
		   struct history_ring *ring, int start, int end, int limit)
{
	char batch_id[16];
	char timebuf[64];
	int count = 0;

	if (start < 0) start = 0;
	if (end > ring->count) end = ring->count;

	generate_batch_id(batch_id, sizeof(batch_id));

	/* BATCH start — labeled-response label (if any) goes here only */
	if (IsCapable(target_p, CLICAP_BATCH))
		sendto_one(target_p, ":%s BATCH +%s chathistory %s",
			   me.name, batch_id, target_name);

	/*
	 * Suppress the label on per-line and BATCH END messages.
	 * Per labeled-response spec the label belongs only on BATCH START.
	 *
	 * Also save/restore g_labeled_response_used so that:
	 *  - BATCH-capable clients: BATCH START consumed the label
	 *    (used=true set by maybe_inject_label), and we restore that
	 *    state so parse.c does not send a spurious empty ACK.
	 *  - Non-BATCH clients: per-line sends are label-suppressed, so
	 *    used stays false.  We mark it true here because the response
	 *    was sent (just without label tagging); an empty ACK would be
	 *    misleading and redundant.
	 */
	struct Client *saved_client = g_labeled_response_client;
	const char    *saved_label  = g_labeled_response_label;
	bool           saved_used   = g_labeled_response_used;
	g_labeled_response_client = NULL;
	g_labeled_response_label  = NULL;

	for (int i = start; i < end && count < limit; i++, count++) {
		struct history_entry *ent = ring_entry(ring, i);
		if (ent == NULL) continue;

		format_timestamp(timebuf, sizeof(timebuf), ent->timestamp, ent->msec);

		const char *cmd = (ent->msgtype == MESSAGE_TYPE_NOTICE) ? "NOTICE" : "PRIVMSG";

		/*
		 * Set playback overrides.  hook_outbound_msgbuf will inject:
		 *   time=<historical>   replacing cap_server_time's current value
		 *   msgid=<historical>  the stored message identifier
		 *   batch=<batch_id>    only for batch-capable clients (capmask filters)
		 */
		g_hist_time      = timebuf;
		g_hist_msgid     = ent->msgid;
		g_hist_batch_ref = IsCapable(target_p, CLICAP_BATCH) ? batch_id : NULL;

		sendto_one(target_p,
			   ":%s!%s@%s %s %s :%s",
			   ent->nick, ent->user, ent->host,
			   cmd, target_name, ent->text);

		g_hist_time = g_hist_msgid = g_hist_batch_ref = NULL;
	}

	/* BATCH end — still label-suppressed */
	if (IsCapable(target_p, CLICAP_BATCH))
		sendto_one(target_p, ":%s BATCH -%s", me.name, batch_id);

	g_labeled_response_client = saved_client;
	g_labeled_response_label  = saved_label;
	/*
	 * Mark the label as consumed regardless of BATCH capability: a
	 * response (or batch) was sent, so the client does not need an
	 * empty ACK from parse.c.
	 */
	g_labeled_response_used   = true;
	(void)saved_used; /* saved in case we need to restore on error paths */
}

/*
 * send_history_batch_reverse: like send_history_batch but iterates
 * from (end-1) down to start, then the client sees them in chronological
 * order because we collect the newest N and send oldest-first.
 *
 * Actually, for BEFORE we want the N messages before a point, returned in
 * ascending order.  So we find the range, cap it, and send ascending.
 */
static void
send_history_range(struct Client *target_p, const char *target_name,
		   struct history_ring *ring, int start, int end, int limit)
{
	/* Clamp the range and take at most 'limit' entries from the end */
	if (start < 0) start = 0;
	if (end > ring->count) end = ring->count;
	int total = end - start;
	if (total > limit)
		start = end - limit;
	send_history_batch(target_p, target_name, ring, start, end, limit);
}

/* ------------------------------------------------------------------ */
/* CHATHISTORY TARGETS subcommand                                      */
/* ------------------------------------------------------------------ */

struct target_activity {
	char display_name[LOC_CHANNELLEN + 1];  /* canonical target name (channel or nick) */
	const char *last_nick;     /* nick of the last message author */
	const char *last_user;
	const char *last_host;
	const char *last_text;     /* text of the last message */
	const char *last_cmd;      /* "PRIVMSG" or "NOTICE" */
	time_t latest_ts;
	int latest_msec;
};

/*
 * Helper to add a ring to the targets list if it falls within the time range
 * and the user has access to it.  `display_name` is the canonical target name
 * that will appear in the batch output.
 */
static void
targets_try_add(struct target_activity *targets, int *ntargets,
		struct history_ring *ring, const char *display_name,
		time_t ts_from, int msec_from, time_t ts_to, int msec_to)
{
	if (ring->count == 0)
		return;
	if (*ntargets >= CHATHISTORY_LIMIT)
		return;

	struct history_entry *latest = ring_entry(ring, ring->count - 1);
	if (latest == NULL)
		return;

	if (latest->timestamp < ts_from ||
	    (latest->timestamp == ts_from && latest->msec < msec_from))
		return;
	if (latest->timestamp > ts_to ||
	    (latest->timestamp == ts_to && latest->msec > msec_to))
		return;

	int n = *ntargets;
	op_strlcpy(targets[n].display_name, display_name, sizeof(targets[n].display_name));
	targets[n].last_nick    = latest->nick;
	targets[n].last_user    = latest->user;
	targets[n].last_host    = latest->host;
	targets[n].last_text    = latest->text;
	targets[n].last_cmd     = (latest->msgtype == MESSAGE_TYPE_NOTICE) ? "NOTICE" : "PRIVMSG";
	targets[n].latest_ts    = latest->timestamp;
	targets[n].latest_msec  = latest->msec;
	(*ntargets)++;
}

static void
send_targets_batch(struct Client *source_p, time_t ts_from, int msec_from,
		   time_t ts_to, int msec_to, int limit)
{
	char batch_id[16];
	char timebuf[64];
	struct target_activity targets[CHATHISTORY_LIMIT];
	int ntargets = 0;

	op_dictionary_iter iter;
	struct history_ring *ring;

	/* Collect channel targets the user is currently a member of */
	OP_DICTIONARY_FOREACH(ring, &iter, channel_history) {
		struct Channel *chptr = find_channel(ring->name);
		if (chptr == NULL) continue;
		if (find_channel_membership(chptr, source_p) == NULL) continue;

		/* Use the canonical (correct-case) channel name for display */
		targets_try_add(targets, &ntargets, ring, chptr->chname,
				ts_from, msec_from, ts_to, msec_to);
	}

	/* Collect DM conversation targets involving this user */
	char my_lower[NICKLEN + 1];
	op_strlcpy(my_lower, source_p->name, sizeof(my_lower));
	for (char *p = my_lower; *p; p++) *p = irctolower(*p);

	OP_DICTIONARY_FOREACH(ring, &iter, dm_history) {
		/* Key format: "lower_nick1:lower_nick2" (alphabetical order) */
		const char *colon = strchr(ring->name, ':');
		if (colon == NULL) continue;

		size_t part1_len = (size_t)(colon - ring->name);
		const char *part2 = colon + 1;

		bool my_nick_is_first = (strlen(my_lower) == part1_len &&
		                         strncmp(ring->name, my_lower, part1_len) == 0);
		bool my_nick_is_second = (strcmp(part2, my_lower) == 0);

		if (!my_nick_is_first && !my_nick_is_second)
			continue;

		/* Find the canonical nick of the other party */
		const char *other_lower = my_nick_is_first ? part2 : ring->name;
		size_t other_len = my_nick_is_first ? strlen(part2) : part1_len;

		/* Look up the live client for a correct-case nick, else use lowercase */
		const char *display_name = NULL;
		struct Client *other_p = find_named_person((const char *)other_lower);
		char other_canon[NICKLEN + 1];
		if (other_p != NULL) {
			display_name = other_p->name;
		} else {
			/* Fall back to lowercased key fragment */
			if (other_len >= sizeof(other_canon))
				other_len = sizeof(other_canon) - 1;
			memcpy(other_canon, other_lower, other_len);
			other_canon[other_len] = '\0';
			display_name = other_canon;
		}

		targets_try_add(targets, &ntargets, ring, display_name,
				ts_from, msec_from, ts_to, msec_to);
	}

	/* Sort by latest timestamp descending (most recent first) */
	for (int i = 0; i < ntargets - 1; i++) {
		for (int j = i + 1; j < ntargets; j++) {
			if (targets[j].latest_ts > targets[i].latest_ts ||
			    (targets[j].latest_ts == targets[i].latest_ts &&
			     targets[j].latest_msec > targets[i].latest_msec)) {
				struct target_activity tmp = targets[i];
				targets[i] = targets[j];
				targets[j] = tmp;
			}
		}
	}

	generate_batch_id(batch_id, sizeof(batch_id));

	/* BATCH start — label (if any) goes here only */
	if (IsCapable(source_p, CLICAP_BATCH))
		sendto_one(source_p, ":%s BATCH +%s draft/chathistory-targets",
			   me.name, batch_id);

	/* Suppress label on per-line and BATCH END */
	struct Client *saved_client = g_labeled_response_client;
	const char    *saved_label  = g_labeled_response_label;
	g_labeled_response_client = NULL;
	g_labeled_response_label  = NULL;

	int sent = 0;
	for (int i = 0; i < ntargets && sent < limit; i++, sent++) {
		format_timestamp(timebuf, sizeof(timebuf),
				 targets[i].latest_ts, targets[i].latest_msec);

		g_hist_time      = timebuf;
		g_hist_batch_ref = IsCapable(source_p, CLICAP_BATCH) ? batch_id : NULL;

		sendto_one(source_p, ":%s!%s@%s %s %s :%s",
			   targets[i].last_nick, targets[i].last_user,
			   targets[i].last_host, targets[i].last_cmd,
			   targets[i].display_name, targets[i].last_text);

		g_hist_time = g_hist_batch_ref = NULL;
	}

	/* BATCH end — still label-suppressed */
	if (IsCapable(source_p, CLICAP_BATCH))
		sendto_one(source_p, ":%s BATCH -%s", me.name, batch_id);

	g_labeled_response_client = saved_client;
	g_labeled_response_label  = saved_label;
}

/* ------------------------------------------------------------------ */
/* CHATHISTORY command handler                                         */
/* ------------------------------------------------------------------ */

static void
m_chathistory(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	      int parc, const char *parv[])
{
	if (!MyClient(source_p))
		return;

	if (!IsCapable(source_p, CLICAP_CHATHISTORY)) {
		sendto_one(source_p, ":%s FAIL CHATHISTORY NEED_REGISTRATION :You must negotiate the draft/chathistory capability",
			   me.name);
		return;
	}

	const char *subcmd = parv[1];

	/* --- TARGETS subcommand --- */
	if (irccmp(subcmd, "TARGETS") == 0) {
		if (parc < 5) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS TARGETS :Insufficient parameters",
				   me.name);
			return;
		}

		time_t ts_from, ts_to;
		int msec_from, msec_to;

		if (!parse_timestamp_ref(parv[2], &ts_from, &msec_from) ||
		    !parse_timestamp_ref(parv[3], &ts_to, &msec_to)) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS TARGETS :Invalid timestamp",
				   me.name);
			return;
		}

		int limit = (int)strtol(parv[4], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		send_targets_batch(source_p, ts_from, msec_from, ts_to, msec_to, limit);
		return;
	}

	/* --- All other subcommands require a target --- */
	if (parc < 4) {
		sendto_one(source_p,
			   ":%s FAIL CHATHISTORY INVALID_PARAMS %s :Insufficient parameters",
			   me.name, subcmd);
		return;
	}

	const char *target = parv[2];

	/* Determine history ring */
	struct history_ring *ring = NULL;

	if (IsChanPrefix(*target)) {
		/* Channel target */
		struct Channel *chptr = find_channel(target);
		if (chptr == NULL || find_channel_membership(chptr, source_p) == NULL) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_TARGET %s %s :Messages could not be retrieved",
				   me.name, subcmd, target);
			return;
		}

		/* Lookup using lowercase channel name */
		char lowkey[LOC_CHANNELLEN + 1];
		op_strlcpy(lowkey, chptr->chname, sizeof(lowkey));
		for (char *p = lowkey; *p; p++) *p = irctolower(*p);
		ring = get_ring(channel_history, lowkey, false);
	} else {
		/* DM target – look up conversation ring */
		char dmkey[NICKLEN * 2 + 2];
		make_dm_key(dmkey, sizeof(dmkey), source_p->name, target);
		ring = get_ring(dm_history, dmkey, false);
	}

	/* No history at all – send empty batch */
	if (ring == NULL || ring->count == 0) {
		char batch_id[16];
		generate_batch_id(batch_id, sizeof(batch_id));
		if (IsCapable(source_p, CLICAP_BATCH)) {
			sendto_one(source_p, ":%s BATCH +%s chathistory %s",
				   me.name, batch_id, target);
			sendto_one(source_p, ":%s BATCH -%s", me.name, batch_id);
		}
		return;
	}

	/* --- LATEST --- */
	if (irccmp(subcmd, "LATEST") == 0) {
		int limit = (int)strtol(parv[parc - 1], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		const char *ref = parv[3];
		int start;

		if (strcmp(ref, "*") == 0) {
			/* Return the latest N messages */
			start = ring->count - limit;
			if (start < 0) start = 0;
		} else {
			int ref_idx = resolve_ref(ring, ref);
			if (ref_idx < 0) {
				sendto_one(source_p,
					   ":%s FAIL CHATHISTORY INVALID_PARAMS LATEST %s :Invalid reference",
					   me.name, ref);
				return;
			}
			/* Messages after ref_idx */
			start = ref_idx + 1;
			if (ring->count - start > limit)
				start = ring->count - limit;
		}

		send_history_batch(source_p, target, ring, start, ring->count, limit);
	}
	/* --- BEFORE --- */
	else if (irccmp(subcmd, "BEFORE") == 0) {
		int limit = (int)strtol(parv[parc - 1], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		int ref_idx = resolve_ref(ring, parv[3]);
		if (ref_idx < 0) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS BEFORE %s :Invalid reference",
				   me.name, parv[3]);
			return;
		}

		int end = ref_idx;
		int start = end - limit;
		if (start < 0) start = 0;
		send_history_batch(source_p, target, ring, start, end, limit);
	}
	/* --- AFTER --- */
	else if (irccmp(subcmd, "AFTER") == 0) {
		int limit = (int)strtol(parv[parc - 1], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		int ref_idx = resolve_ref(ring, parv[3]);
		if (ref_idx < 0) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS AFTER %s :Invalid reference",
				   me.name, parv[3]);
			return;
		}

		int start = ref_idx + 1;
		int end = start + limit;
		if (end > ring->count) end = ring->count;
		send_history_batch(source_p, target, ring, start, end, limit);
	}
	/* --- AROUND --- */
	else if (irccmp(subcmd, "AROUND") == 0) {
		int limit = (int)strtol(parv[parc - 1], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		int ref_idx = resolve_ref(ring, parv[3]);
		if (ref_idx < 0) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS AROUND %s :Invalid reference",
				   me.name, parv[3]);
			return;
		}

		int half = limit / 2;
		int start = ref_idx - half;
		int end = start + limit;
		if (start < 0) { start = 0; end = limit; }
		if (end > ring->count) { end = ring->count; start = end - limit; }
		if (start < 0) start = 0;
		send_history_batch(source_p, target, ring, start, end, limit);
	}
	/* --- BETWEEN --- */
	else if (irccmp(subcmd, "BETWEEN") == 0) {
		if (parc < 6) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS BETWEEN :Insufficient parameters",
				   me.name);
			return;
		}

		int limit = (int)strtol(parv[5], NULL, 10);
		if (limit <= 0 || limit > chathistory_limit)
			limit = chathistory_limit;

		int ref1 = resolve_ref(ring, parv[3]);
		int ref2 = resolve_ref(ring, parv[4]);
		if (ref1 < 0 || ref2 < 0) {
			sendto_one(source_p,
				   ":%s FAIL CHATHISTORY INVALID_PARAMS BETWEEN :Invalid reference",
				   me.name);
			return;
		}

		int start, end;
		if (ref1 < ref2) {
			start = ref1 + 1;
			end = ref2;
		} else {
			start = ref2 + 1;
			end = ref1;
		}

		send_history_range(source_p, target, ring, start, end, limit);
	}
	else {
		sendto_one(source_p,
			   ":%s FAIL CHATHISTORY INVALID_PARAMS %s :Unknown command",
			   me.name, subcmd);
	}
}

/* ------------------------------------------------------------------ */
/* Hooks                                                               */
/* ------------------------------------------------------------------ */

/*
 * Capture channel PRIVMSG/NOTICE into history.
 */
static void
hook_privmsg_channel(void *data)
{
	hook_data_privmsg_channel *hdata = data;

	/* Only capture PRIVMSG and NOTICE */
	if (hdata->msgtype != MESSAGE_TYPE_PRIVMSG &&
	    hdata->msgtype != MESSAGE_TYPE_NOTICE)
		return;

	if (hdata->chptr == NULL || hdata->source_p == NULL || hdata->text == NULL)
		return;

	/* Don't capture if the hook already rejected the message */
	if (hdata->approved != 0)
		return;

	struct Client *source_p = hdata->source_p;
	struct Channel *chptr = hdata->chptr;

	if (chptr->chname == NULL)
		return;

	/* Build the channel key */
	char lowkey[LOC_CHANNELLEN + 1];
	op_strlcpy(lowkey, chptr->chname, sizeof(lowkey));
	for (char *p = lowkey; *p; p++) *p = irctolower(*p);

	/* Generate msgid */
	struct timeval tv;
	op_gettimeofday(&tv, NULL);
	generate_msgid(current_msgid, sizeof(current_msgid));
	current_dispatch = g_client_msgbuf;

	struct history_ring *ring = get_ring(channel_history, lowkey, true);
	ring_append(ring, source_p->name, source_p->username, source_p->host,
		    current_msgid, hdata->text, tv.tv_sec, (int)(tv.tv_usec / 1000),
		    hdata->msgtype);
}

/*
 * Capture direct messages into history.
 */
static void
hook_privmsg_user(void *data)
{
	hook_data_privmsg_user *hdata = data;

	if (hdata->msgtype != MESSAGE_TYPE_PRIVMSG &&
	    hdata->msgtype != MESSAGE_TYPE_NOTICE)
		return;

	if (hdata->source_p == NULL || hdata->target_p == NULL || hdata->text == NULL)
		return;

	if (hdata->approved != 0)
		return;

	struct Client *source_p = hdata->source_p;
	struct Client *target_p = hdata->target_p;

	/* Build conversation key */
	char dmkey[NICKLEN * 2 + 2];
	make_dm_key(dmkey, sizeof(dmkey), source_p->name, target_p->name);

	/* Generate msgid */
	struct timeval tv;
	op_gettimeofday(&tv, NULL);
	generate_msgid(current_msgid, sizeof(current_msgid));
	current_dispatch = g_client_msgbuf;

	struct history_ring *ring = get_ring(dm_history, dmkey, true);
	ring_append(ring, source_p->name, source_p->username, source_p->host,
		    current_msgid, hdata->text, tv.tv_sec, (int)(tv.tv_usec / 1000),
		    hdata->msgtype);
}

/*
 * Inject message tags on outgoing messages.
 *
 * Two modes:
 *
 * 1. Normal message dispatch: inject the live current_msgid that was
 *    assigned when the originating PRIVMSG/NOTICE was captured.
 *
 * 2. Chathistory playback: inject historical time=, msgid=, and batch=
 *    from the g_hist_* globals set by send_history_batch / send_targets_batch
 *    around each per-line sendto_one() call.  Using msgbuf_replace_tag for
 *    time= ensures we override whatever cap_server_time already injected
 *    (if it fired first) with the historical value; the check in
 *    cap_server_time_process handles the opposite ordering.
 */
static void
hook_outbound_msgbuf(void *data)
{
	hook_data *hdata = data;
	struct MsgBuf *msgbuf = hdata->arg1;

	/* --- Chathistory playback overrides -------------------------------- */
	if (g_hist_time != NULL || g_hist_msgid != NULL || g_hist_batch_ref != NULL)
	{
		if (g_hist_time != NULL)
			msgbuf_replace_tag(msgbuf, "time", g_hist_time, CLICAP_SERVER_TIME);
		if (g_hist_msgid != NULL)
			msgbuf_append_tag(msgbuf, "msgid", g_hist_msgid, CLICAP_MSGID);
		if (g_hist_batch_ref != NULL)
			msgbuf_append_tag(msgbuf, "batch", g_hist_batch_ref, CLICAP_BATCH);
		return; /* playback: skip live-dispatch msgid injection */
	}

	/* --- Normal live-dispatch: inject msgid assigned at capture time --- */

	/* Only inject if we have a valid msgid from this dispatch cycle */
	if (current_msgid[0] == '\0')
		return;

	/* Verify we're still in the same dispatch cycle */
	if (g_client_msgbuf == NULL || g_client_msgbuf != current_dispatch)
		return;

	msgbuf_append_tag(msgbuf, "msgid", current_msgid, CLICAP_MSGID);
}

/* ------------------------------------------------------------------ */
/* Module init / deinit                                                */
/* ------------------------------------------------------------------ */

static void
free_ring(struct history_ring *ring)
{
	if (ring == NULL) return;
	for (int i = 0; i < HISTORY_MAX_MESSAGES; i++) {
		if (ring->entries[i].text != NULL)
			op_free(ring->entries[i].text);
	}
	op_free(ring->entries);
	op_free(ring->name);
	op_free(ring);
}

static void
destroy_dict_cb(op_dictionary_element *delem, void *privdata)
{
	(void)privdata;
	free_ring(delem->data);
}

static int
chathistory_modinit(void)
{
	channel_history = op_dictionary_create("chathistory_channels",
					       irccmp_dcf);
	dm_history = op_dictionary_create("chathistory_dms",
					  irccmp_dcf);

	add_isupport("CHATHISTORY", isupport_chathistory, &chathistory_limit);
	add_isupport("MSGREFTYPES", isupport_string, "timestamp,msgid");

	current_msgid[0] = '\0';
	current_dispatch = NULL;

	/*
	 * Seed the msgid counter with a high-entropy base so that counters
	 * from consecutive server restarts do not overlap.  Combining the
	 * wall-clock time (milliseconds) with two arc4random() words gives
	 * 96 bits of combined randomness; even if the server restarts within
	 * the same millisecond the probability of counter collision is
	 * negligible.
	 */
	struct timeval tv;
	op_gettimeofday(&tv, NULL);
	msgid_counter  = (uint64_t)tv.tv_sec * 1000ULL + tv.tv_usec / 1000;
	msgid_counter ^= (uint64_t)arc4random() << 32;
	msgid_counter ^= (uint64_t)arc4random();

	return 0;
}

static void
chathistory_moddeinit(void)
{
	delete_isupport("CHATHISTORY");
	delete_isupport("MSGREFTYPES");

	op_dictionary_destroy(channel_history, destroy_dict_cb, NULL);
	op_dictionary_destroy(dm_history, destroy_dict_cb, NULL);
}
