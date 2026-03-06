/*
 * ophion: next-generation ircd.
 * channel.h: Channel structures, flags, predicates, and function declarations.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2004 ircd-ratbox development team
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

#ifndef OPHION_CHANNEL_H
#define OPHION_CHANNEL_H

#include <setup.h>

/* -------------------------------------------------------------------------
 * Buffer and parameter limits
 * ---------------------------------------------------------------------- */

#define MODEBUFLEN          200

/* Maximum mode-change log entries per channel (CAP_MSEQ ring buffer). */
#define MSEQ_LOG_MAX        32

#define MAXMODEPARAMS       4   /* max mode params per client MODE command */
#define MAXMODEPARAMSSERV   10  /* max mode params per server TMODE line */

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

struct Client;
struct matchset;
struct membership;   /* defined below struct Channel */

/* -------------------------------------------------------------------------
 * Hot (broadcast-path) membership data
 *
 * A flat array of these structs mirrors chptr->locmembers for local members,
 * enabling sequential (cache-prefetchable) access in the broadcast hot path
 * instead of chasing the locmembers dlink list.
 *
 * 16 bytes per entry → 4 entries per 64-byte cache line.
 * ---------------------------------------------------------------------- */
typedef struct {
	struct Client     *client_p; /* 8 bytes */
	struct membership *msptr;    /* 8 bytes — authoritative flags & state */
} membership_hot_t;

/* -------------------------------------------------------------------------
 * Core channel structures
 * ---------------------------------------------------------------------- */

/* Per-channel mode flags and parameters. */
struct Mode {
	unsigned int mode;               /* bitmask of MODE_* flags */
	int          limit;              /* +l user limit (0 = unset) */
	char         key[KEYLEN];        /* +k channel key */
	unsigned int join_num;           /* +j: max joins per join_time window */
	unsigned int join_time;          /* +j: window length in seconds */
	char         forward[LOC_CHANNELLEN + 1]; /* +y: forward-to channel */
};

/* One entry in the per-channel mode-change log (CAP_MSEQ incremental resync).
 *
 * modebuf holds the compact mode string (e.g. "+im-k"), parabuf holds the
 * space-separated parameters in TS6 UID form (e.g. "9AAAB0001 9BAAB0002").
 * Both are heap-allocated; freed by channel_modelog_free().
 */
struct ModeLogEntry {
	uint64_t       seq;      /* value of channel mode_seq AFTER this change */
	char          *modebuf;  /* heap-allocated TS6 mode string  */
	char          *parabuf;  /* heap-allocated UID param string */
	op_dlink_node  node;     /* link in Channel.mode_log        */
};

/* A channel on the network. */
struct Channel {
	op_dlink_node  node;           /* link in global_channel_list */
	struct Mode    mode;
	char          *mode_lock;      /* MLOCK string, or NULL */
	char          *topic;          /* current topic text, or NULL */
	char          *topic_info;     /* "setter!user@host", or NULL */
	time_t         topic_time;     /* TS of the last topic set */
	time_t         last_knock;     /* TS of last KNOCK (flood guard) */

	op_dlink_list  members;        /* all members (remote + local) */
	op_dlink_list  locmembers;     /* local members only */

	/* Flat array for local-member broadcast (hot path).
	 * local_hot[0..local_count) mirrors locmembers but is contiguous in
	 * memory, enabling prefetch-friendly linear access.  Allocated with
	 * op_malloc/op_realloc; freed in destroy_channel(). */
	membership_hot_t *local_hot;   /* heap-allocated hot-member array */
	uint32_t          local_count; /* used slots */
	uint32_t          local_cap;   /* allocated capacity */

	/* -----------------------------------------------------------------------
	 * Privilege buckets — pre-sorted local membership for O(K) broadcast.
	 *
	 * send_all is a linked list used only for bookkeeping (the hot path for
	 * ALL_MEMBERS uses local_hot[]).  The three filtered buckets are flat
	 * contiguous arrays, identical in layout to local_hot[], enabling the
	 * same prefetch-friendly sequential iteration.
	 *
	 * INVARIANTS:
	 *   1. A membership appears ONLY in buckets consistent with its flags.
	 *   2. Buckets contain LOCAL clients only (remote members are excluded).
	 *   3. Buckets are updated only when state changes, never during send.
	 *   4. membership.*_idx == UINT32_MAX ↔ not in the corresponding array.
	 *
	 * send_all      — linked list: every local member
	 * ops_hot[]     — flat array: CHFL_CHANOP | CHFL_OWNER
	 * voice_hot[]   — flat array: CHFL_CHANOP | CHFL_OWNER | CHFL_VOICE
	 * talk_hot[]    — flat array: speakers given current +m state
	 *                   +m set   → CHFL_CHANOP | CHFL_OWNER | CHFL_VOICE
	 *                   +m clear → every local member
	 * --------------------------------------------------------------------- */
	op_dlink_list    send_all;        /* linked list: all local members */

	membership_hot_t *ops_hot;        /* flat array: local ops             */
	uint32_t          ops_count;      /* used slots in ops_hot             */
	uint32_t          ops_cap;        /* allocated capacity                */

	membership_hot_t *voice_hot;      /* flat array: local ops + voiced    */
	uint32_t          voice_count;
	uint32_t          voice_cap;

	membership_hot_t *talk_hot;       /* flat array: local speakers        */
	uint32_t          talk_count;
	uint32_t          talk_cap;

	op_dlink_list  invites;        /* clients holding an /INVITE */
	op_dlink_list  banlist;        /* +b ban list */
	op_dlink_list  exceptlist;     /* +e exception list */
	op_dlink_list  invexlist;      /* +I invite-exception list */
	op_dlink_list  quietlist;      /* +Z quiet list */

	/* Flood control (leaky bucket). */
	time_t         first_received_message_time;
	int            received_number_of_privmsgs;
	int            flood_noticed;

	/* +j join-throttle state. */
	unsigned int   join_count;     /* joins within the current window */
	unsigned int   join_delta;     /* timestamp of the window start */

	time_t         bants;          /* ban-cache invalidation stamp */
	time_t         channelts;      /* channel creation TS */
	char          *chname;         /* channel name (heap-allocated) */

	/* Mode sequence counter (CAP_MSEQ).
	 * Incremented on every mode change so remote servers can detect
	 * dropped/reordered mode messages and request a RESYNC.
	 *
	 * mode_log is a bounded FIFO of the most recent MSEQ_LOG_MAX mode
	 * changes in UID wire form.  The oldest entry is evicted when the
	 * ring is full.  mode_log_len tracks the number of entries.
	 *
	 * Invariant: every entry in mode_log has entry->seq <= mode_seq.
	 * If the oldest entry has seq > peer_seq+1, we cannot satisfy a
	 * RESYNC from that peer incrementally and fall back to full SJOIN. */
	uint64_t       mode_seq;
	op_dlink_list  mode_log;       /* ring of struct ModeLogEntry */
	size_t         mode_log_len;   /* entries currently in mode_log */

	/* MSYNC rate-limiting (CAP_MSEQ).
	 * A rogue peer could spam MSYNC to trigger repeated log-replay or full
	 * SJOIN bursts.  We allow at most MSEQ_MSYNC_MAX_RATE responses per
	 * channel per second.  msync_burst resets to 0 each second. */
	time_t         last_msync_sec; /* second of the last MSYNC reply     */
	uint8_t        msync_burst;    /* replies sent in that second         */

	/* Cache for the last can_send / access check. */
	struct Client *last_checked_client;
	time_t         last_checked_ts;
	unsigned int   last_checked_type;
	int            last_checked_result;

	op_dlink_list  prop_list;      /* channel properties (PROP) */
	op_dlink_list  access_list;    /* channel access list (ACL) */
};

/* -------------------------------------------------------------------------
 * Privilege-bucket membership bits (stored in membership.sendmask).
 *
 * These bits record which privilege buckets this membership is in.
 * Maintained exclusively by channel_recompute_membership(); never set by hand.
 * For the three flat-array buckets, *_idx == UINT32_MAX ↔ PMASK_IN_* not set.
 * ---------------------------------------------------------------------- */
#define PMASK_IN_ALL    0x01u   /* linked in chptr->send_all (dlist)   */
#define PMASK_IN_OPS    0x02u   /* present in chptr->ops_hot[]  array  */
#define PMASK_IN_VOICE  0x04u   /* present in chptr->voice_hot[] array */
#define PMASK_IN_TALK   0x08u   /* present in chptr->talk_hot[]  array */

/* Per-user membership record linking a client to a channel. */
struct membership {
	op_dlink_node  channode;       /* link in chptr->members */
	op_dlink_node  locchannode;    /* link in chptr->locmembers (local only) */
	op_dlink_node  usernode;       /* link in client_p->user->channel */
	op_dlink_node  hashnode;       /* link in membership_hash bucket */

	struct Channel *chptr;
	struct Client  *client_p;
	unsigned int    flags;         /* CHFL_* membership flags */

	time_t          bants;         /* stamp for ban cache (CHFL_BANNED) */
	time_t          qbants;        /* stamp for quiet cache (CHFL_QUIETED) */

	/* Per-membership flood counters (PROP override). */
	time_t          flood_kick_time;
	int             flood_kick_count;
	time_t          flood_mode_time;
	int             flood_mode_count;
	time_t          flood_prop_time;
	int             flood_prop_count;

	/* -----------------------------------------------------------------------
	 * Privilege-bucket membership state.
	 *
	 * bucket_all_node: intrusive dlink node in chptr->send_all.
	 *
	 * For the three flat hot arrays (ops_hot, voice_hot, talk_hot) we store
	 * the member's current index in the array instead of a list node.  This
	 * enables O(1) swap-delete without a linear scan.
	 *
	 *   UINT32_MAX == not present in the corresponding array.
	 *
	 * sendmask: bitmask of PMASK_IN_* flags indicating active memberships.
	 * INVARIANT: only local (MyClient) members are ever inserted into
	 * buckets.  Remote members always have sendmask == 0.
	 * --------------------------------------------------------------------- */
	op_dlink_node  bucket_all_node;    /* link in chptr->send_all (dlist) */
	uint32_t       local_idx;          /* index in chptr->local_hot[]     */
	uint32_t       ops_idx;            /* index in chptr->ops_hot[]       */
	uint32_t       voice_idx;          /* index in chptr->voice_hot[]     */
	uint32_t       talk_idx;           /* index in chptr->talk_hot[]      */
	uint32_t       sendmask;           /* PMASK_* bits: active bucket membership */
};

#define BANLEN 195

/* A ban, exception, invite-exception, or quiet-list entry. */
struct Ban {
	char          *banstr;    /* the mask string */
	char          *who;       /* setter nick!user@host */
	time_t         when;      /* timestamp when set */
	time_t         expire_at; /* unix timestamp when ban expires; 0 = permanent */
	char          *forward;   /* forward channel for this ban, or NULL */
	op_dlink_node  node;
};

/* A channel access-list entry. */
struct AccessEntry {
	char          *mask;
	char          *who;
	time_t         when;
	unsigned int   flags;
	op_dlink_node  node;
};

/* -------------------------------------------------------------------------
 * Channel mode table types
 * ---------------------------------------------------------------------- */

struct mode_letter {
	int  mode;
	char letter;
};

/* One mode-change record, built by set_channel_mode and consumed by
 * send_cap_mode_changes. */
struct ChModeChange {
	char        letter;
	const char *arg;  /* parameter string (nick or mask) */
	const char *id;   /* UID form of arg, used for server propagation */
	int         dir;  /* MODE_ADD or MODE_DEL */
	int         mems; /* membership class this change applies to */
};

typedef void (*ChannelModeFunc)(struct Client *source_p, struct Channel *chptr,
				int alevel, int parc, int *parn,
				const char **parv, int *errors,
				int dir, char c, long mode_type);

struct ChannelMode {
	ChannelModeFunc set_func;
	long            mode_type;
};

typedef int (*ExtbanFunc)(const char *data, struct Client *client_p,
			  struct Channel *chptr, long mode_type);

/* -------------------------------------------------------------------------
 * can_send() return values
 * ---------------------------------------------------------------------- */

#define CAN_SEND_NO    0  /* blocked (banned, quieted, +m without voice, …) */
#define CAN_SEND_NONOP 1  /* allowed as a regular member */
#define CAN_SEND_OPV   2  /* allowed as op or voiced (bypasses +m) */

/* -------------------------------------------------------------------------
 * Membership status flags (CHFL_*)
 * ---------------------------------------------------------------------- */

#define CHFL_PEON        0x0000  /* ordinary channel member */
#define CHFL_VOICE       0x0001  /* +v: the power to speak in +m channels */
#define CHFL_CHANOP      0x0002  /* +o: channel operator */
#define CHFL_OWNER       0x0004  /* +q: channel owner */
#define CHFL_ADMIN       CHFL_OWNER  /* compatibility alias */

/* Cached permission bits (not wire flags). */
#define CHFL_BANNED      0x0008  /* cached: user is +b banned */
#define CHFL_QUIETED     0x0010  /* cached: user is +Z quieted */

/* Membership-class selectors (used by sendto_channel_*). */
#define ONLY_SERVERS          0x0020
#define ONLY_OPERS            0x0040
#define ONLY_CAN_TALK         0x0080  /* send_can_talk bucket: speakers given current +m */
#define ALL_MEMBERS           CHFL_PEON
#define ONLY_CHANOPS          (CHFL_CHANOP | CHFL_OWNER)
#define ONLY_CHANOPSVOICED    (ONLY_CHANOPS | CHFL_VOICE)

/* Ban-list mode type flags (used in extban matching). */
#define CHFL_BAN         0x10000000
#define CHFL_EXCEPTION   0x20000000
#define CHFL_INVEX       0x40000000
#define CHFL_QUIET       0x08000000

#define CHFL_ACL         (CHFL_EXCEPTION | CHFL_INVEX)

/* -------------------------------------------------------------------------
 * Channel mode flags (Mode.mode bitmask)
 * ---------------------------------------------------------------------- */

#define MODE_PRIVATE    0x0001  /* +p: private channel */
#define MODE_SECRET     0x0002  /* +s: secret channel */
#define MODE_MODERATED  0x0004  /* +m: only voiced/ops may speak */
#define MODE_TOPICLIMIT 0x0008  /* +t: only ops may set topic */
#define MODE_INVITEONLY 0x0010  /* +i: invite-only */
#define MODE_NOPRIVMSGS 0x0020  /* +n: no external messages */
#define MODE_EXLIMIT    0x0100  /* +E: exempt from ban/exception list limits */
#define MODE_PERMANENT  0x0200  /* +P: channel persists when empty */
#define MODE_OPMODERATE 0x0400  /* +z: rejected messages forwarded to ops */
#define MODE_FREEINVITE 0x0800  /* +g: any member may /INVITE */
#define MODE_FREETARGET 0x1000  /* +F: may be forwarded to without auth */
#define MODE_DISFORWARD 0x2000  /* +Q: disable channel forwarding */

/* -------------------------------------------------------------------------
 * Mode-change direction
 * ---------------------------------------------------------------------- */

#define MODE_QUERY   0
#define MODE_ADD     1
#define MODE_DEL    -1

/* -------------------------------------------------------------------------
 * Extban result codes
 * ---------------------------------------------------------------------- */

#define EXTBAN_INVALID  -1  /* invalid mask — false even when negated */
#define EXTBAN_NOMATCH   0  /* valid mask, no match */
#define EXTBAN_MATCH     1  /* matches */

/* -------------------------------------------------------------------------
 * Channel predicates
 * ---------------------------------------------------------------------- */

#define SecretChannel(x)    ((x) && ((x)->mode.mode & MODE_SECRET))
#define HiddenChannel(x)    ((x) && ((x)->mode.mode & MODE_PRIVATE))
#define PubChannel(x)       (!(x) || ((x)->mode.mode & (MODE_PRIVATE | MODE_SECRET)) == 0)
#define ShowChannel(v, c)   (PubChannel(c) || IsMember((v), (c)))

#define IsMember(who, chan) \
	((who) && (who)->user && find_channel_membership((chan), (who)) ? 1 : 0)

#define IsChannelName(name) ((name) && IsChanPrefix(*(name)))

/* -------------------------------------------------------------------------
 * Membership predicates
 * ---------------------------------------------------------------------- */

#define is_owner(x)          ((x) && (x)->flags & CHFL_OWNER)
#define is_admin(x)          is_owner(x)  /* compatibility alias */
#define is_chanop(x)         ((x) && (x)->flags & CHFL_CHANOP)
#define is_voiced(x)         ((x) && (x)->flags & CHFL_VOICE)
#define is_chanop_voiced(x)  ((x) && (x)->flags & (CHFL_CHANOP | CHFL_VOICE | CHFL_OWNER))
#define can_send_banned(x)   ((x) && (x)->flags & CHFL_BANNED)
#define can_send_quieted(x)  ((x) && (x)->flags & CHFL_QUIETED)

/* -------------------------------------------------------------------------
 * Global channel list
 * ---------------------------------------------------------------------- */

extern op_dlink_list global_channel_list;

/* -------------------------------------------------------------------------
 * Function declarations — initialisation
 * ---------------------------------------------------------------------- */

void init_channels(void);

/* -------------------------------------------------------------------------
 * Function declarations — allocation
 * ---------------------------------------------------------------------- */

struct Channel *allocate_channel(const char *chname);
void            free_channel(struct Channel *chptr);

struct Ban *allocate_ban(const char *banstr, const char *who, const char *forward);
void        free_ban(struct Ban *bptr);

/* -------------------------------------------------------------------------
 * Function declarations — channel lifecycle
 * ---------------------------------------------------------------------- */

void destroy_channel(struct Channel *chptr);
void free_channel_list(op_dlink_list *list);
void expire_channel_bans(void *unused);

/* -------------------------------------------------------------------------
 * Function declarations — mode-change log (CAP_MSEQ)
 * ---------------------------------------------------------------------- */

/* Append a mode change (in ChModeChange[] form) to chptr->mode_log.
 * Evicts the oldest entry when the log is full (MSEQ_LOG_MAX entries).
 * No-op if mode_count == 0 or all entries have letter == 0. */
void channel_modelog_append(struct Channel *chptr,
                            struct ChModeChange mode_changes[], int mode_count);

/* Free all entries in chptr->mode_log and reset mode_log_len to 0. */
void channel_modelog_free(struct Channel *chptr);

/* -------------------------------------------------------------------------
 * Function declarations — membership
 * ---------------------------------------------------------------------- */

struct membership *find_channel_membership(struct Channel *chptr,
					   struct Client  *client_p);
const char        *find_channel_status(struct membership *msptr, int combine);

void add_user_to_channel(struct Channel *chptr, struct Client *client_p,
			 int flags);
void remove_user_from_channel(struct membership *msptr);
void remove_user_from_channels(struct Client *client_p);
void invalidate_bancache_user(struct Client *client_p);

/* Recompute which privilege buckets a membership belongs to.
 * Must be called after any change to msptr->flags or to the client's
 * local/remote status.  No-op for remote members (sendmask stays 0). */
void channel_recompute_membership(struct membership *msptr);
/* Recompute all local members of chptr; call after channel-wide mode changes
 * that affect send bucket eligibility (e.g. +m/-m). */
void channel_recompute_all_local(struct Channel *chptr);


/* -------------------------------------------------------------------------
 * Function declarations — JOIN broadcast
 * ---------------------------------------------------------------------- */

void send_channel_join(struct Channel *chptr, struct Client *client_p);

/* -------------------------------------------------------------------------
 * Function declarations — validation
 * ---------------------------------------------------------------------- */

bool check_channel_name(const char *name);

/* -------------------------------------------------------------------------
 * Function declarations — invites
 * ---------------------------------------------------------------------- */

void del_invite(struct Channel *chptr, struct Client *who);

/* -------------------------------------------------------------------------
 * Function declarations — ban / quiet checking
 * ---------------------------------------------------------------------- */

int is_banned(struct Channel *chptr, struct Client *who,
	      struct membership *msptr, const struct matchset *ms,
	      const char **forward);

int is_quieted(struct Channel *chptr, struct Client *who,
	       struct membership *msptr);

/* -------------------------------------------------------------------------
 * Function declarations — join / send permission
 * ---------------------------------------------------------------------- */

int can_join(struct Client *source_p, struct Channel *chptr,
	     const char *key, const char **forward);

int can_send(struct Channel *chptr, struct Client *who,
	     struct membership *msptr);

/* -------------------------------------------------------------------------
 * Function declarations — flood control
 * ---------------------------------------------------------------------- */

bool flood_attack_channel(int p_or_n, struct Client *source_p,
			  struct Channel *chptr);

struct Channel *find_bannickchange_channel(struct Client *client_p);

/* -------------------------------------------------------------------------
 * Function declarations — NAMES reply
 * ---------------------------------------------------------------------- */

void channel_member_names(struct Channel *chptr, struct Client *client_p,
			  int show_eon);

/* -------------------------------------------------------------------------
 * Function declarations — topic
 * ---------------------------------------------------------------------- */

void set_channel_topic(struct Channel *chptr, const char *topic,
		       const char *topic_info, time_t topicts);

/* -------------------------------------------------------------------------
 * Function declarations — mode serialisation
 * ---------------------------------------------------------------------- */

const char *channel_modes(struct Channel *chptr, struct Client *who);

void send_cap_mode_changes(struct Client *client_p, struct Client *source_p,
			   struct Channel *chptr,
			   struct ChModeChange mode_changes[], int mode_count);

/* -------------------------------------------------------------------------
 * Function declarations — spambot
 * ---------------------------------------------------------------------- */

void check_spambot_warning(struct Client *source_p, const char *name);

/* -------------------------------------------------------------------------
 * Function declarations — RESV
 * ---------------------------------------------------------------------- */

void resv_chan_forcepart(const char *name, const char *reason, int temp_time);

/* -------------------------------------------------------------------------
 * Function declarations — mode engine (chmode.c)
 * ---------------------------------------------------------------------- */

extern struct ChannelMode chmode_table[256];

void set_channel_mode(struct Client *client_p, struct Client *source_p,
		      struct Channel *chptr, struct membership *msptr,
		      int parc, const char *parv[]);
void set_channel_mlock(struct Client *client_p, struct Client *source_p,
		       struct Channel *chptr, const char *newmlock,
		       bool propagate);

bool add_id(struct Client *source_p, struct Channel *chptr,
	    const char *banid, const char *forward,
	    op_dlink_list *list, long mode_type);

struct Ban *del_id(struct Channel *chptr, const char *banid,
		   op_dlink_list *list, long mode_type);

/* -------------------------------------------------------------------------
 * Function declarations — extbans
 * ---------------------------------------------------------------------- */

extern ExtbanFunc extban_table[256];

int         match_extban(const char *banstr, struct Client *client_p,
			 struct Channel *chptr, long mode_type);
int         valid_extban(const char *banstr, struct Client *client_p,
			 struct Channel *chptr, long mode_type);
const char *get_extban_string(void);
void        extban_init(void);
int         extban_is_enabled(unsigned char type_char);

/* -------------------------------------------------------------------------
 * Function declarations — channel access
 * ---------------------------------------------------------------------- */

int get_channel_access(struct Client *source_p, struct Channel *chptr,
		       struct membership *msptr, int dir, const char *modestr);

extern int h_get_channel_access;

/* -------------------------------------------------------------------------
 * Function declarations — capability tracking (capab.c)
 * ---------------------------------------------------------------------- */

extern void init_chcap_usage_counts(void);
extern void set_chcap_usage_counts(struct Client *serv_p);
extern void unset_chcap_usage_counts(struct Client *serv_p);

#endif /* OPHION_CHANNEL_H */
