/*
 * ophion: next-generation ircd.
 * msgbuf.c: IRC message buffer parsing and serialisation.
 *
 * Copyright (c) 2016 William Pitcock <nenolod@dereferenced.org>
 * Copyright (c) 2025 ophion development team
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice is present in all copies.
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

#include "stdinc.h"
#include "ircd_defs.h"
#include "msgbuf.h"
#include "client.h"
#include "ircd.h"

/* -------------------------------------------------------------------------
 * IRCv3 tag value escape tables
 *
 * tag_escape_table[c]:   c -> escape char to write after backslash (0 = no escape)
 * tag_unescape_table[c]: escape char after '\' -> decoded byte (0 = literal)
 *
 * IRCv3 spec: https://ircv3.net/specs/extensions/message-tags
 *
 *   Escape  Decoded value
 *   ------  -------------
 *   \:      ;   (0x3B)
 *   \s      ' ' (0x20)
 *   \\      \   (0x5C)
 *   \r      CR  (0x0D)
 *   \n      LF  (0x0A)
 * ---------------------------------------------------------------------- */

/* Characters that must be escaped when writing a tag value. */
static const char tag_escape_table[256] = {
	/*        x0   x1   x2   x3   x4   x5   x6   x7   x8   x9   xA   xB   xC   xD   xE   xF */
	/* 0x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, 'n',   0,   0, 'r',   0,   0,
	/* 1x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 2x */ 's',   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 3x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, ':',   0,   0,   0,   0,
	/* 4x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 5x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,'\\',   0,   0,   0,
};

/* Escape characters to decoded bytes when reading a tag value. */
static const char tag_unescape_table[256] = {
	/*        x0   x1   x2   x3   x4   x5   x6   x7   x8   x9   xA   xB   xC   xD   xE   xF */
	/* 0x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 1x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 2x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 3x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0, ';',   0,   0,   0,   0,   0,
	/* 4x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
	/* 5x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,'\\',   0,   0,   0,
	/* 6x */   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,'\n',   0,
	/* 7x */   0,   0,'\r',' ',   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
};

/* -------------------------------------------------------------------------
 * Parsing
 * ---------------------------------------------------------------------- */

/*
 * msgbuf_unescape_value - decode IRCv3 tag value escapes in-place.
 *
 * Walks the value string, replacing each "\X" sequence with its decoded
 * byte.  Unknown escapes are passed through as the literal character.
 * A trailing lone backslash is dropped (spec: undefined, consume silently).
 */
static void
msgbuf_unescape_value(char *value)
{
	if (value == NULL)
		return;

	const char *in  = value;
	char       *out = value;

	while (*in != '\0') {
		if (*in != '\\') {
			*out++ = *in++;
			continue;
		}

		/* Consume the backslash and peek at the next character. */
		in++;
		if (*in == '\0')
			break; /* trailing lone backslash: drop it */

		const char decoded = tag_unescape_table[(unsigned char)*in];
		*out++ = decoded ? decoded : *in;
		in++;
	}

	*out = '\0';
}

/*
 * msgbuf_parse - parse an IRC message line into a MsgBuf.
 *
 * Single-pass design: one forward scan through the input builds the tag index,
 * locates the origin prefix, and splits command/parameters — without calling
 * strchr() multiple times on the same region.
 *
 * `line` is modified in-place (NUL bytes are inserted to separate tokens).
 * Returns PARSE_SUCCESS on success, or a PARSE_* error code on failure.
 */
int
msgbuf_parse(struct MsgBuf *msgbuf, char *line)
{
	msgbuf_init(msgbuf);

	char *ch = line;

	/* --- IRCv3 message tags (@...) ---------------------------------- */
	if (*ch == '@') {
		char *tags_start = ch + 1;
		char *tags_end   = NULL;

		/* Single forward scan: locate end-of-tags space and enforce limit. */
		char *p          = tags_start;
		char *last_delim = NULL; /* last ';' seen — safe truncation point */
		while (*p != '\0' && *p != ' ') {
			if ((size_t)(p - line) >= TAGSLEN - 1) {
				/*
				 * Tags block exceeds the wire limit.  Truncate at
				 * the last complete tag boundary (the ';' before the
				 * current tag) rather than mid-tag, so the tokeniser
				 * below never sees a partial key or value.
				 */
				char *cut = (last_delim != NULL) ? last_delim : p;
				*cut = '\0';
				tags_end = cut;
				break;
			}
			if (*p == ';')
				last_delim = p;
			p++;
		}

		if (tags_end == NULL) {
			if (*p == '\0')
				return PARSE_UNTERMINATED_TAGS;
			tags_end = p;
		}

		/* NUL-terminate the tags block and advance past the space. */
		*tags_end = '\0';
		ch = tags_end + 1;

		/* Single-pass tag tokeniser: scan for ';' and '=' simultaneously. */
		char *t = tags_start;
		while (*t != '\0') {
			char *key   = t;
			char *value = NULL;

			/* Scan to ';' or end, watching for '=' to split key/value. */
			while (*t != '\0' && *t != ';') {
				if (*t == '=' && value == NULL) {
					*t    = '\0'; /* NUL-terminate key */
					value = t + 1;
				}
				t++;
			}

			bool has_next = (*t == ';');
			if (has_next)
				*t++ = '\0'; /* NUL-terminate value (or key if no '=') */

			if (*key != '\0') {
				msgbuf_unescape_value(value);
				msgbuf_append_tag(msgbuf, key, value, 0);
			}

			if (!has_next)
				break;
		}
	}

	/* --- Enforce maximum data length (single strlen pass) ----------- */
	{
		size_t dlen = 0;
		char  *p    = ch;
		while (*p != '\0' && dlen < DATALEN) {
			p++;
			dlen++;
		}
		if (*p != '\0')
			*p = '\0'; /* truncate */
	}

	/* --- Origin prefix (:nick!user@host or :server) ----------------- */
	if (*ch == ':') {
		ch++;
		msgbuf->origin = ch;

		/* Scan forward for the separating space. */
		char *end = ch;
		while (*end != '\0' && *end != ' ')
			end++;
		if (*end == '\0')
			return PARSE_UNTERMINATED_ORIGIN;

		*end = '\0';
		ch   = end + 1;
	}

	if (*ch == '\0')
		return PARSE_NO_COMMAND;

	/* --- Command and parameters ------------------------------------- */
	msgbuf->endp   = ch + strlen(ch);
	msgbuf->n_para = op_string_to_array(ch, (char **)msgbuf->para, MAXPARA);

	if (msgbuf->n_para == 0)
		return PARSE_NO_PARAMS;

	msgbuf->cmd = msgbuf->para[0];
	return PARSE_SUCCESS;
}

/*
 * msgbuf_reconstruct_tail - restore NUL separators to spaces from para[n]
 * onward, so that msgbuf->para[n] spans to msgbuf->endp as a single string.
 *
 * Used when a handler needs the trailing parameters as one unsplit blob
 * (e.g. for passing to an external parser).
 */
void
msgbuf_reconstruct_tail(struct MsgBuf *msgbuf, size_t n)
{
	if (msgbuf->endp == NULL || n >= msgbuf->n_para)
		return;

	/* Find where para[n] should begin. */
	const char *start = (n == 0)
		? msgbuf->para[0]
		: msgbuf->para[n - 1] + strlen(msgbuf->para[n - 1]) + 1;

	/* Already spans to the end — nothing to do. */
	if (n == msgbuf->n_para && start == msgbuf->endp)
		return;

	msgbuf->para[n] = start;

	/* Restore internal NUL separators to spaces.
	 * Cast away const: safe because msgbuf->endp witnesses the buffer is mutable. */
	for (char *p = (char *)start; p < msgbuf->endp; p++) {
		if (*p == '\0')
			*p = ' ';
	}
}

/* -------------------------------------------------------------------------
 * Unparsing
 * ---------------------------------------------------------------------- */

/*
 * msgbuf_unparse_tags - serialise message tags into `buf`.
 *
 * Writes "@tag1[=val1];tag2[=val2] " (including the trailing space) for
 * every tag whose capmask has at least one bit in common with `capmask`.
 * Tags or values that would overflow the buffer are silently dropped; the
 * output is always a well-formed (possibly truncated) tags block.
 *
 * Returns the number of bytes written (0 if no applicable tags exist).
 */
static size_t
msgbuf_unparse_tags(char *buf, size_t buflen,
		    const struct MsgBuf *msgbuf, unsigned int capmask)
{
	/* Reserve two bytes at the end: one for the trailing ' ', one for NUL. */
	const char *const end = &buf[buflen - 2];
	char *output  = buf;
	char *commit  = buf; /* last confirmed complete tag */
	bool  has_tags = false;

	for (size_t i = 0; i < msgbuf->n_tags; i++) {
		const struct MsgTag *tag = &msgbuf->tags[i];

		if ((tag->capmask & capmask) == 0)
			continue;

		/* Skip tags with missing or empty keys rather than emitting a
		 * dangling '@' or ';' that we might not be able to complete. */
		if (tag->key == NULL)
			continue;
		const size_t keylen = strlen(tag->key);
		if (keylen == 0)
			continue;

		/* Separator: '@' for the first tag, ';' for subsequent ones. */
		if (output >= end)
			break;
		*output++ = has_tags ? ';' : '@';

		/* Key. */
		if (output + keylen > end)
			break;
		memcpy(output, tag->key, keylen);
		output += keylen;

		/* Optional "=<escaped-value>". */
		if (tag->value != NULL) {
			if (output >= end)
				break;
			*output++ = '=';

			const char   *v    = tag->value;
			const size_t  vlen = strlen(v);

			/* Guard on the unescaped length first; the escaping loop
			 * re-checks per character for escaped pairs. */
			if (output + vlen > end)
				break;

			bool overflow = false;
			for (size_t n = 0; n < vlen; n++) {
				const unsigned char c      = (unsigned char)v[n];
				const char          escape = tag_escape_table[c];

				if (escape) {
					if (output + 2 > end) { overflow = true; break; }
					*output++ = '\\';
					*output++ = escape;
				} else {
					if (output >= end)  { overflow = true; break; }
					*output++ = c;
				}
			}
			if (overflow)
				break;
		}

		/* Tag written successfully — advance the commit checkpoint. */
		has_tags = true;
		commit   = output;
	}

	if (has_tags)
		*commit++ = ' ';

	*commit = '\0';
	return (size_t)(commit - buf);
}

/*
 * msgbuf_unparse_linebuf_tags - linebuf callback wrapper for msgbuf_unparse_tags.
 *
 * The op_linebuf system calls this to fill the tags prefix of an outbound
 * message.  `data` must point to a MsgBuf_str_data.
 */
int
msgbuf_unparse_linebuf_tags(char *buf, size_t buflen, void *data)
{
	const struct MsgBuf_str_data *str_data = data;
	return (int)msgbuf_unparse_tags(buf, buflen, str_data->msgbuf, str_data->caps);
}

/*
 * msgbuf_unparse_prefix - write the tags + origin prefix into `buf`.
 *
 * Adjusts *buflen so that the caller knows how much space remains for the
 * message body.  Returns the number of bytes written.
 */
int
msgbuf_unparse_prefix(char *buf, size_t *buflen,
		      const struct MsgBuf *msgbuf, unsigned int capmask)
{
	buf[0] = '\0';

	/* Tags occupy at most TAGSLEN + 1 bytes. */
	size_t tags_buflen = (*buflen > TAGSLEN + 1) ? TAGSLEN + 1 : *buflen;
	size_t used = 0;

	if (msgbuf->n_tags > 0)
		used = msgbuf_unparse_tags(buf, tags_buflen, msgbuf, capmask);

	/* Cap *buflen to tags + data so callers don't write past the wire limit. */
	const size_t data_bufmax = used + DATALEN + 1;
	if (*buflen > data_bufmax)
		*buflen = data_bufmax;

	const char *origin = msgbuf->origin ? msgbuf->origin : me.name;

	/* op_snprintf_append returns the total bytes now in buf (cumulative),
	 * so assign (not accumulate) after each call. */
	int ret = op_snprintf_append(buf, *buflen, ":%s ", origin);
	if (ret > 0) used = (size_t)ret;

	if (msgbuf->cmd != NULL) {
		ret = op_snprintf_append(buf, *buflen, "%s ", msgbuf->cmd);
		if (ret > 0) used = (size_t)ret;
	}

	if (msgbuf->target != NULL) {
		ret = op_snprintf_append(buf, *buflen, "%s ", msgbuf->target);
		if (ret > 0) used = (size_t)ret;
	}

	if (used > data_bufmax - 1)
		used = data_bufmax - 1;

	return (int)used;
}

/*
 * msgbuf_unparse - serialise a complete MsgBuf (tags + origin + params) into `buf`.
 *
 * The last parameter is colon-quoted if it contains spaces.
 * Returns 0 on success.
 */
int
msgbuf_unparse(char *buf, size_t buflen,
	       const struct MsgBuf *msgbuf, unsigned int capmask)
{
	size_t buflen_copy = buflen;
	msgbuf_unparse_prefix(buf, &buflen_copy, msgbuf, capmask);

	for (size_t i = 0; i < msgbuf->n_para; i++) {
		const bool last_with_spaces =
			(i == msgbuf->n_para - 1) &&
			strchr(msgbuf->para[i], ' ') != NULL;
		const char *fmt = last_with_spaces
			? (i == 0 ? ":%s"  : " :%s")
			: (i == 0 ? "%s"   : " %s");

		op_snprintf_append(buf, buflen_copy, fmt, msgbuf->para[i]);
	}

	return 0;
}

/*
 * msgbuf_vunparse_fmt - serialise tags + origin prefix, then vsnprintf the body.
 *
 * Writes "[@tags] :<origin> <cmd> [<target>] <fmt...>" into `buf`.
 * Returns 0 on success.
 */
int
msgbuf_vunparse_fmt(char *buf, size_t buflen,
		    const struct MsgBuf *head, unsigned int capmask,
		    const char *fmt, va_list va)
{
	size_t buflen_copy = buflen;
	msgbuf_unparse_prefix(buf, &buflen_copy, head, capmask);

	const size_t prefixlen = strlen(buf);
	vsnprintf(buf + prefixlen, buflen_copy - prefixlen, fmt, va);
	return 0;
}

/* msgbuf_unparse_fmt - varargs wrapper around msgbuf_vunparse_fmt. */
int
msgbuf_unparse_fmt(char *buf, size_t buflen,
		   const struct MsgBuf *head, unsigned int capmask,
		   const char *fmt, ...)
{
	va_list va;
	va_start(va, fmt);
	const int res = msgbuf_vunparse_fmt(buf, buflen, head, capmask, fmt, va);
	va_end(va);
	return res;
}

/* -------------------------------------------------------------------------
 * MsgBuf_cache -- per-send capability-keyed linebuf cache
 *
 * A single outbound message may need to be formatted differently for each
 * unique set of IRCv3 capabilities held by the receiving clients (e.g. one
 * variant with message-tags, one without).  MsgBuf_cache memoises those
 * variants in a small fixed-size LRU list so they are built at most once
 * per flush cycle.
 * ---------------------------------------------------------------------- */

/*
 * msgbuf_cache_init - initialise a cache with a pre-formatted message body.
 *
 * `message` is an op_strf_t chain that is rendered once into cache->message.
 * Tags are taken from `msgbuf` and rendered on demand per capability set.
 */
void
msgbuf_cache_init(struct MsgBuf_cache *cache,
		  const struct MsgBuf *msgbuf, const op_strf_t *message)
{
	cache->msgbuf = msgbuf;
	cache->head   = NULL;
	cache->overall_capmask = 0;

	for (size_t i = 0; i < msgbuf->n_tags; i++)
		cache->overall_capmask |= msgbuf->tags[i].capmask;

	for (int i = 0; i < MSGBUF_CACHE_SIZE; i++) {
		cache->entry[i].caps = 0;
		cache->entry[i].next = NULL;
	}

	op_fsnprint(cache->message, sizeof(cache->message), message);
}

/* msgbuf_cache_initf - like msgbuf_cache_init but with a printf-style prefix. */
void
msgbuf_cache_initf(struct MsgBuf_cache *cache,
		   const struct MsgBuf *msgbuf, const op_strf_t *message,
		   const char *format, ...)
{
	va_list va;
	op_strf_t strings = { .format = format, .format_args = &va, .next = message };

	va_start(va, format);
	msgbuf_cache_init(cache, msgbuf, &strings);
	va_end(va);
}

/*
 * msgbuf_cache_get - return the linebuf for a given capability set.
 *
 * Looks up `caps` in the LRU list.  On a hit the entry is promoted to the
 * front.  On a miss a new linebuf is built; if all MSGBUF_CACHE_SIZE slots
 * are occupied the least-recently-used entry is evicted and recycled.
 *
 * The returned pointer is valid until msgbuf_cache_free() is called.
 */
buf_head_t *
msgbuf_cache_get(struct MsgBuf_cache *cache, unsigned int caps)
{
	/*
	 * Walk the LRU list looking for a matching entry.
	 *
	 * After the loop:
	 *   hit   -- the matched entry, or NULL on a miss
	 *   prev  -- the entry immediately before `hit` (or before the tail)
	 *   ante  -- the entry before `prev` (needed to unlink the tail on eviction)
	 *   n     -- number of entries visited
	 */
	struct MsgBuf_cache_entry *hit  = NULL;
	struct MsgBuf_cache_entry *prev = NULL;
	struct MsgBuf_cache_entry *ante = NULL;
	struct MsgBuf_cache_entry *cur  = cache->head;
	int n = 0;

	while (cur != NULL) {
		if (cur->caps == caps) {
			hit = cur;
			break;
		}
		ante = prev;
		prev = cur;
		cur  = cur->next;
		n++;
	}

	if (hit == NULL) {
		if (n < MSGBUF_CACHE_SIZE) {
			/* Use the next unused array slot. */
			hit  = &cache->entry[n];
			prev = NULL;
		} else {
			/* All slots used — evict the LRU tail (prev). */
			hit = prev;
			if (ante != NULL)
				ante->next = NULL; /* unlink tail from predecessor */
			prev = NULL; /* reset so the move-to-head step is clean */
			op_linebuf_donebuf(&hit->linebuf);
		}

		/* Build the linebuf for the new entry. */
		struct MsgBuf_str_data str_data = {
			.msgbuf = cache->msgbuf,
			.caps   = caps,
		};
		op_strf_t strings[2] = {
			{
				.func      = msgbuf_unparse_linebuf_tags,
				.func_args = &str_data,
				.length    = TAGSLEN + 1,
				.next      = &strings[1],
			},
			{
				.format = cache->message,
				.length = DATALEN + 1,
				.next   = NULL,
			},
		};

		hit->caps = caps;
		op_linebuf_newbuf(&hit->linebuf);
		op_linebuf_put(&hit->linebuf, &strings[0]);
	}

	/* Promote the hit entry to the front of the LRU list. */
	if (cache->head != hit) {
		if (prev != NULL)
			prev->next = hit->next;
		hit->next   = cache->head;
		cache->head = hit;
	}

	return &hit->linebuf;
}

/*
 * msgbuf_cache_free - release all linebuf resources held by the cache.
 *
 * Must be called after the enclosing send operation completes.  The cache
 * struct itself is caller-managed (typically stack-allocated).
 */
void
msgbuf_cache_free(struct MsgBuf_cache *cache)
{
	for (struct MsgBuf_cache_entry *e = cache->head; e != NULL; e = e->next)
		op_linebuf_donebuf(&e->linebuf);

	cache->head = NULL;
}
