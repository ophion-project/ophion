/*
 * ophion: an advanced internet relay chat daemon.
 * msgbuf.h: IRC message buffer types and inline helpers.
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

#ifndef OPHION_MSGBUF_H
#define OPHION_MSGBUF_H

/* Maximum number of message parameters (including the command verb). */
#define MAXPARA 15

/* -------------------------------------------------------------------------
 * Core message types
 * ---------------------------------------------------------------------- */

/* One IRCv3 message tag key=value pair. */
struct MsgTag {
	const char  *key;      /* tag name (must be non-NULL when sending) */
	const char  *value;    /* tag value, or NULL for a boolean tag */
	unsigned int capmask;  /* client caps required to receive this tag */
};

/*
 * MsgBuf - a parsed or to-be-serialised IRC message.
 *
 * Parsing fills every field; for outbound messages only origin, cmd/target,
 * and the tags array need to be populated before calling msgbuf_unparse_*.
 */
struct MsgBuf {
	/* IRCv3 message tags */
	size_t        n_tags;          /* number of populated tag slots */
	struct MsgTag tags[MAXPARA];   /* tag storage (up to MAXPARA tags) */

	/* Prefix fields */
	const char   *origin;  /* ":nick!user@host" origin, or NULL → me.name */
	const char   *target;  /* optional secondary target field, or NULL */
	const char   *cmd;     /* command verb (== para[0] after parsing) */
	char         *endp;    /* one-past-end of the mutable parameter region */

	/* Parameters */
	size_t        n_para;          /* total parameter count (≥1 for a valid message) */
	const char   *para[MAXPARA];   /* para[0] == cmd; subsequent entries follow */
};

/* -------------------------------------------------------------------------
 * Capability-keyed linebuf cache
 *
 * A single outbound message may need different wire representations for
 * clients with different IRCv3 capability sets.  MsgBuf_cache memoises up
 * to MSGBUF_CACHE_SIZE variants in a fixed-size LRU list so each variant
 * is built at most once per flush cycle.
 * ---------------------------------------------------------------------- */

#define MSGBUF_CACHE_SIZE 32

struct MsgBuf_cache_entry {
	unsigned int              caps;    /* the capability bitmask this entry was built for */
	buf_head_t                linebuf; /* the serialised wire data */
	struct MsgBuf_cache_entry *next;   /* LRU list link */
};

struct MsgBuf_cache {
	const struct MsgBuf       *msgbuf;           /* tag source (borrowed, not owned) */
	char                       message[DATALEN + 1]; /* pre-rendered body (no tags) */
	unsigned int               overall_capmask;  /* OR of all tag capmaskes */

	/* Fixed-size backing array; elements are accessed via the linked list.
	 * Avoids per-entry heap allocations while supporting O(1) promotion. */
	struct MsgBuf_cache_entry  entry[MSGBUF_CACHE_SIZE];
	struct MsgBuf_cache_entry *head; /* MRU end of the LRU list */
};

/* Passed through the op_strf_t function-callback mechanism to convey
 * which MsgBuf and client capability mask to use when rendering tags. */
struct MsgBuf_str_data {
	const struct MsgBuf *msgbuf;
	unsigned int         caps;
};

/* -------------------------------------------------------------------------
 * Parse result codes
 * ---------------------------------------------------------------------- */

enum parse_result {
	PARSE_SUCCESS            = 0,
	PARSE_UNTERMINATED_TAGS  = 1, /* '@...' block has no trailing space */
	PARSE_NO_COMMAND         = 2, /* message has no command verb */
	PARSE_NO_PARAMS          = 3, /* op_string_to_array returned 0 tokens */
	PARSE_UNTERMINATED_ORIGIN = 4, /* ':origin' has no trailing space */
};

/* -------------------------------------------------------------------------
 * Inline helpers
 * ---------------------------------------------------------------------- */

/* Zero-initialise a MsgBuf. */
static inline void
msgbuf_init(struct MsgBuf *msgbuf)
{
	memset(msgbuf, 0, sizeof(*msgbuf));
}

/*
 * msgbuf_append_tag - add an IRCv3 tag to a MsgBuf.
 *
 * No-ops silently when the tag array is full.  `key` must not be NULL.
 * `value` may be NULL for a boolean tag.  `capmask` controls which client
 * capability bits are required for the tag to appear in outbound messages.
 */
static inline void
msgbuf_append_tag(struct MsgBuf *msgbuf, const char *key,
		  const char *value, unsigned int capmask)
{
	if(msgbuf->n_tags < MAXPARA) {
		msgbuf->tags[msgbuf->n_tags].key     = key;
		msgbuf->tags[msgbuf->n_tags].value   = value;
		msgbuf->tags[msgbuf->n_tags].capmask = capmask;
		msgbuf->n_tags++;
	}
}

/*
 * msgbuf_replace_tag - replace an existing tag in-place, or append if absent.
 *
 * Scans the tag array for a tag whose key matches `key`.  If found, updates
 * its value and capmask in place.  If not found, falls through to
 * msgbuf_append_tag.  Useful when one module needs to override a tag value
 * that another module may have already injected (e.g. historical timestamps
 * overriding the current server-time).
 */
static inline void
msgbuf_replace_tag(struct MsgBuf *msgbuf, const char *key,
		   const char *value, unsigned int capmask)
{
	for(size_t i = 0; i < msgbuf->n_tags; i++) {
		if(strcmp(msgbuf->tags[i].key, key) == 0) {
			msgbuf->tags[i].value   = value;
			msgbuf->tags[i].capmask = capmask;
			return;
		}
	}
	msgbuf_append_tag(msgbuf, key, value, capmask);
}

/* -------------------------------------------------------------------------
 * Function declarations
 * ---------------------------------------------------------------------- */

/* Parsing */
int  msgbuf_parse(struct MsgBuf *msgbuf, char *line);
void msgbuf_reconstruct_tail(struct MsgBuf *msgbuf, size_t n);

/* Unparsing */
int  msgbuf_unparse(char *buf, size_t buflen,
		    const struct MsgBuf *msgbuf, unsigned int capmask);
int  msgbuf_unparse_prefix(char *buf, size_t *buflen,
			   const struct MsgBuf *msgbuf, unsigned int capmask);
int  msgbuf_unparse_fmt(char *buf, size_t buflen,
			const struct MsgBuf *head, unsigned int capmask,
			const char *fmt, ...) AFP(5, 6);
int  msgbuf_vunparse_fmt(char *buf, size_t buflen,
			 const struct MsgBuf *head, unsigned int capmask,
			 const char *fmt, va_list va);

/* Linebuf callback (called by the op_strf_t chain mechanism in send.c). */
int  msgbuf_unparse_linebuf_tags(char *buf, size_t buflen, void *data);

/* Cache lifecycle */
void       msgbuf_cache_init(struct MsgBuf_cache *cache,
			     const struct MsgBuf *msgbuf,
			     const op_strf_t *message);
void       msgbuf_cache_initf(struct MsgBuf_cache *cache,
			      const struct MsgBuf *msgbuf,
			      const op_strf_t *message,
			      const char *format, ...) AFP(4, 5);
buf_head_t *msgbuf_cache_get(struct MsgBuf_cache *cache, unsigned int caps);
void        msgbuf_cache_free(struct MsgBuf_cache *cache);

#endif /* OPHION_MSGBUF_H */
