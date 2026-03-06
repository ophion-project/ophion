/*
 * fuzz/fuzz_msgpack.c - libFuzzer harness for the msgpack-link decoder.
 *
 * Fuzzes mp_decode_to_irc() — the function that turns a raw msgpack payload
 * (received on a server-to-server link) back into an IRC text line.  The
 * function under test is copied verbatim from ircd/msgpack_link.c so this
 * file compiles standalone without the full ircd build tree.
 *
 * Build:
 *   clang -fsanitize=fuzzer,address -O1 -g \
 *       -o fuzz_msgpack fuzz/fuzz_msgpack.c
 *
 * Run:
 *   ./fuzz_msgpack [corpus/] [-max_len=4096]
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* Output buffer size: generous IRC max line length */
#define IRC_LINE_MAX  4096

/* -------------------------------------------------------------------------
 * mp_decode_str — copied from ircd/msgpack_link.c
 * ---------------------------------------------------------------------- */

static int
mp_decode_str(const uint8_t *buf, size_t buflen, size_t *pos,
              const char **out_s, size_t *out_len)
{
	if (*pos >= buflen)
		return -1;

	uint8_t tag = buf[(*pos)++];
	size_t  len;

	if ((tag & 0xe0u) == 0xa0u)        /* fixstr */
		len = tag & 0x1fu;
	else if (tag == 0xd9u)              /* str8 */
	{
		if (*pos >= buflen)
			return -1;
		len = buf[(*pos)++];
	}
	else if (tag == 0xdau)              /* str16 */
	{
		if (*pos + 2 > buflen)
			return -1;
		len = ((size_t)buf[*pos] << 8) | (size_t)buf[*pos + 1];
		*pos += 2;
	}
	else
		return -1;

	if (*pos + len > buflen)
		return -1;

	*out_s   = (const char *)(buf + *pos);
	*out_len = len;
	*pos    += len;
	return 0;
}

/* -------------------------------------------------------------------------
 * mp_decode_to_irc — copied from ircd/msgpack_link.c
 * ---------------------------------------------------------------------- */

static int
mp_decode_to_irc(const uint8_t *buf, size_t buflen,
                 char *out, size_t out_cap)
{
	size_t pos = 0;
	char  *p   = out;
	char  *end = out + out_cap - 2;

#define OUT_STR(s, l) do {                              \
	if ((size_t)((end) - (p)) < (l)) return -1;    \
	memcpy(p, (s), (l));                            \
	p += (l);                                       \
} while (0)
#define OUT_CH(c) do { if (p >= end) return -1; *p++ = (char)(c); } while (0)

	if (pos >= buflen || buf[pos++] != 0x93u)
		return -1;

	if (pos >= buflen)
		return -1;
	if (buf[pos] == 0xc0u)
	{
		pos++;
	}
	else
	{
		const char *origin;
		size_t      olen;
		if (mp_decode_str(buf, buflen, &pos, &origin, &olen) < 0)
			return -1;
		OUT_CH(':');
		OUT_STR(origin, olen);
		OUT_CH(' ');
	}

	{
		const char *cmd;
		size_t      clen;
		if (mp_decode_str(buf, buflen, &pos, &cmd, &clen) < 0)
			return -1;
		OUT_STR(cmd, clen);
	}

	if (pos >= buflen)
		return -1;
	uint8_t pt = buf[pos++];
	if ((pt & 0xf0u) != 0x90u)
		return -1;
	size_t n_params = pt & 0x0fu;

	for (size_t i = 0; i < n_params; i++)
	{
		const char *param;
		size_t      plen;
		if (mp_decode_str(buf, buflen, &pos, &param, &plen) < 0)
			return -1;
		OUT_CH(' ');
		if (i == n_params - 1)
			OUT_CH(':');
		OUT_STR(param, plen);
	}

	*p++ = '\r';
	*p++ = '\n';

#undef OUT_STR
#undef OUT_CH

	return (int)(p - out);
}

/* -------------------------------------------------------------------------
 * libFuzzer entry point
 * ---------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 65536)
		return 0;

	char out[IRC_LINE_MAX];
	mp_decode_to_irc(data, size, out, sizeof(out));

	return 0;
}
