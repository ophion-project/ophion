/*
 * fuzz/fuzz_msgbuf.c - libFuzzer harness for msgbuf_parse().
 *
 * Parses arbitrary bytes as an IRC message line.  The function under test
 * is copied verbatim from ircd/msgbuf.c and libop/src/tools.c so that this
 * file compiles standalone without the full ircd build tree.
 *
 * Build:
 *   clang -fsanitize=fuzzer,address -O1 -g \
 *       -o fuzz_msgbuf fuzz/fuzz_msgbuf.c
 *
 * Run:
 *   ./fuzz_msgbuf [corpus/] [-max_len=2048]
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* -------------------------------------------------------------------------
 * Constants from ircd_defs.h / msgbuf.h
 * ---------------------------------------------------------------------- */

#define MAXPARA   15
#define TAGSLEN   512
#define DATALEN   510

/* -------------------------------------------------------------------------
 * op_string_to_array — copied from libop/src/tools.c
 * ---------------------------------------------------------------------- */

static int
op_string_to_array(char *restrict string, char **restrict parv, int maxpara)
{
	char *p, *xbuf = string;
	int x = 0;

	if (string == NULL || string[0] == '\0')
		return x;

	while (*xbuf == ' ')
		xbuf++;
	if (*xbuf == '\0')
		return x;

	do
	{
		if (*xbuf == ':')
		{
			xbuf++;
			parv[x++] = xbuf;
			return x;
		}
		else
		{
			parv[x++] = xbuf;
			if ((p = strchr(xbuf, ' ')) != NULL)
			{
				*p++ = '\0';
				xbuf = p;
			}
			else
				return x;
		}

		while (*xbuf == ' ')
			xbuf++;
		if (*xbuf == '\0')
			return x;
	}
	while (x < maxpara - 1);

	/* Last slot: everything remaining (with or without ':') */
	if (*xbuf == ':')
		xbuf++;
	parv[x++] = xbuf;
	return x;
}

/* -------------------------------------------------------------------------
 * MsgTag / MsgBuf — minimal copies from include/msgbuf.h
 * ---------------------------------------------------------------------- */

struct MsgTag {
	const char  *key;
	const char  *value;
	unsigned int capmask;
};

struct MsgBuf {
	size_t        n_tags;
	struct MsgTag tags[MAXPARA];
	const char   *origin;
	const char   *target;
	const char   *cmd;
	char         *endp;
	size_t        n_para;
	const char   *para[MAXPARA];
};

/* IRCv3 tag value unescape table — copied from ircd/msgbuf.c */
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
		in++;
		if (*in == '\0')
			break;
		const char decoded = tag_unescape_table[(unsigned char)*in];
		*out++ = decoded ? decoded : *in;
		in++;
	}
	*out = '\0';
}

static void
msgbuf_append_tag(struct MsgBuf *msgbuf, const char *key,
		  const char *value, unsigned int capmask)
{
	if (msgbuf->n_tags < MAXPARA) {
		msgbuf->tags[msgbuf->n_tags].key     = key;
		msgbuf->tags[msgbuf->n_tags].value   = value;
		msgbuf->tags[msgbuf->n_tags].capmask = capmask;
		msgbuf->n_tags++;
	}
}

/*
 * msgbuf_parse — copied verbatim from ircd/msgbuf.c.
 * Returns 0 on success, non-zero on parse error.
 */
static int
msgbuf_parse(struct MsgBuf *msgbuf, char *line)
{
	memset(msgbuf, 0, sizeof(*msgbuf));

	char *ch = line;

	if (*ch == '@') {
		char *tags_start = ch + 1;
		char *tags_end   = NULL;

		char *p = tags_start;
		while (*p != '\0' && *p != ' ') {
			if ((size_t)(p - line) >= TAGSLEN - 1) {
				*p = '\0';
				tags_end = p;
				break;
			}
			p++;
		}

		if (tags_end == NULL) {
			if (*p == '\0')
				return 1; /* PARSE_UNTERMINATED_TAGS */
			tags_end = p;
		}

		*tags_end = '\0';
		ch = tags_end + 1;

		char *t = tags_start;
		while (*t != '\0') {
			char *key   = t;
			char *value = NULL;

			while (*t != '\0' && *t != ';') {
				if (*t == '=' && value == NULL) {
					*t    = '\0';
					value = t + 1;
				}
				t++;
			}

			int has_next = (*t == ';');
			if (has_next)
				*t++ = '\0';

			if (*key != '\0') {
				msgbuf_unescape_value(value);
				msgbuf_append_tag(msgbuf, key, value, 0);
			}

			if (!has_next)
				break;
		}
	}

	{
		size_t dlen = 0;
		char  *p    = ch;
		while (*p != '\0' && dlen < DATALEN) {
			p++;
			dlen++;
		}
		if (*p != '\0')
			*p = '\0';
	}

	if (*ch == ':') {
		ch++;
		msgbuf->origin = ch;

		char *end = ch;
		while (*end != '\0' && *end != ' ')
			end++;
		if (*end == '\0')
			return 4; /* PARSE_UNTERMINATED_ORIGIN */

		*end = '\0';
		ch   = end + 1;
	}

	if (*ch == '\0')
		return 2; /* PARSE_NO_COMMAND */

	msgbuf->endp   = ch + strlen(ch);
	msgbuf->n_para = (size_t)op_string_to_array(ch, (char **)msgbuf->para, MAXPARA);

	if (msgbuf->n_para == 0)
		return 3; /* PARSE_NO_PARAMS */

	msgbuf->cmd = msgbuf->para[0];
	return 0; /* PARSE_SUCCESS */
}

/* -------------------------------------------------------------------------
 * libFuzzer entry point
 * ---------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* msgbuf_parse modifies the buffer in-place — work on a mutable copy. */
	if (size == 0 || size > 4096)
		return 0;

	char *buf = malloc(size + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	/* Strip trailing CR/LF that the read path normally drops. */
	size_t len = size;
	while (len > 0 && (buf[len - 1] == '\r' || buf[len - 1] == '\n'))
		buf[--len] = '\0';

	struct MsgBuf msgbuf;
	msgbuf_parse(&msgbuf, buf);

	free(buf);
	return 0;
}
