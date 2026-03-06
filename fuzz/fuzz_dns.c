/*
 * fuzz/fuzz_dns.c - libFuzzer harness for the DNS wire-format codec.
 *
 * Exercises two code paths from ircd/res.c:
 *
 *   (a) dns_name_decode  — parse a DNS name (with compression pointers) from
 *       the fuzzer-supplied byte stream treated as a DNS packet.
 *
 *   (b) dns_name_encode  — round-trip: use part of the input as a dotted
 *       hostname label and encode it to wire format, then decode it back.
 *
 * The functions under test are copied verbatim from ircd/res.c so this file
 * compiles standalone without the full ircd build tree.
 *
 * Build:
 *   clang -fsanitize=fuzzer,address -O1 -g \
 *       -o fuzz_dns fuzz/fuzz_dns.c
 *
 * Run:
 *   ./fuzz_dns [corpus/] [-max_len=1024]
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <ctype.h>

/* -------------------------------------------------------------------------
 * Constants from ircd/res.c
 * ---------------------------------------------------------------------- */

#define DNS_MAXLABEL  63
#define DNS_PTR_HI    0xC0

/* -------------------------------------------------------------------------
 * dns_name_encode — copied from ircd/res.c
 * ---------------------------------------------------------------------- */

static int
dns_name_encode(unsigned char *dst, size_t dstlen, const char *name)
{
	unsigned char *p   = dst;
	unsigned char *end = dst + dstlen;
	const char    *src = name;

	while (*src) {
		const char *dot    = src;
		while (*dot && *dot != '.')
			dot++;

		size_t lablen = (size_t)(dot - src);

		if (lablen == 0) {
			src = dot + (*dot == '.' ? 1 : 0);
			continue;
		}
		if (lablen > DNS_MAXLABEL)
			return -1;
		if (p + 1 + lablen >= end)
			return -1;

		*p++ = (unsigned char)lablen;
		memcpy(p, src, lablen);
		p  += lablen;
		src = dot + (*dot == '.' ? 1 : 0);
	}

	if (p >= end)
		return -1;
	*p++ = 0;
	return (int)(p - dst);
}

/* -------------------------------------------------------------------------
 * dns_name_decode — copied from ircd/res.c
 * ---------------------------------------------------------------------- */

static int
dns_name_decode(const unsigned char *msg, size_t msglen,
                size_t off, char *dst, size_t dstlen)
{
	const unsigned char *p        = msg + off;
	const unsigned char *msg_end  = msg + msglen;
	char                *d        = dst;
	char                *d_end    = dst + dstlen;
	int                  jumped   = 0;
	size_t               consumed = 0;
	int                  hops     = 0;

	while (p < msg_end) {
		unsigned int n = (unsigned int)*p;

		if ((n & DNS_PTR_HI) == DNS_PTR_HI) {
			if (p + 1 >= msg_end)
				return -1;
			if (!jumped)
				consumed = (size_t)(p - (msg + off)) + 2;
			size_t new_off = ((n & 0x3F) << 8) | (unsigned int)p[1];
			if (new_off >= msglen)
				return -1;
			p      = msg + new_off;
			jumped = 1;
			if (++hops > 16)
				return -1;
		} else if ((n & DNS_PTR_HI) == 0) {
			p++;
			if (n == 0)
				break;
			if (p + n > msg_end)
				return -1;
			if (d != dst) {
				if (d >= d_end - 1)
					return -1;
				*d++ = '.';
			}
			if ((size_t)(d_end - d) <= n)
				return -1;
			for (unsigned int i = 0; i < n; i++)
				*d++ = (char)tolower((unsigned char)*p++);
		} else {
			return -1;
		}
	}

	if (d >= d_end)
		return -1;
	*d = '\0';

	if (!jumped)
		consumed = (size_t)(p - (msg + off));
	return (int)consumed;
}

/* -------------------------------------------------------------------------
 * dns_name_skip — copied from ircd/res.c (needed for completeness)
 * ---------------------------------------------------------------------- */

static int
dns_name_skip(const unsigned char *msg, size_t msglen, size_t off)
{
	const unsigned char *p     = msg + off;
	const unsigned char *end   = msg + msglen;
	const unsigned char *start = p;

	while (p < end) {
		unsigned int n = (unsigned int)*p;
		if ((n & DNS_PTR_HI) == DNS_PTR_HI) {
			if (p + 1 >= end)
				return -1;
			return (int)((p - start) + 2);
		} else if ((n & DNS_PTR_HI) == 0) {
			p++;
			if (n == 0)
				return (int)(p - start);
			if (p + n > end)
				return -1;
			p += n;
		} else {
			return -1;
		}
	}
	return -1;
}

/* -------------------------------------------------------------------------
 * libFuzzer entry point
 * ---------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2 || size > 1024)
		return 0;

	char dst[256];

	/*
	 * Path A: treat the entire input as a DNS packet and decode a name
	 * starting at offset 0.  This exercises compression pointer handling,
	 * hop-count limits, and label boundary checks.
	 */
	dns_name_decode(data, size, 0, dst, sizeof(dst));

	/*
	 * Path B: if we have at least 2 bytes, try different offsets so
	 * that the name parser starts partway into the buffer (simulating
	 * scanning past a DNS header and question section).
	 */
	size_t off = (size_t)(data[0] & 0x7f);  /* offset 0–127 */
	if (off < size)
		dns_name_decode(data, size, off, dst, sizeof(dst));

	/*
	 * Path C: use the first data[0] & 0x3f bytes as a hostname label and
	 * round-trip it through encode→decode.
	 */
	size_t lablen = (size_t)(data[0] & 0x3f);   /* 0–63 */
	if (lablen > 0 && lablen + 1 <= size)
	{
		/* NUL-terminate the label to use it as a dotted hostname. */
		char   name[256];
		size_t cplen = lablen < 255 ? lablen : 255;
		memcpy(name, data + 1, cplen);
		name[cplen] = '\0';

		unsigned char wire[512];
		int enc_len = dns_name_encode(wire, sizeof(wire), name);
		if (enc_len > 0)
			dns_name_decode(wire, (size_t)enc_len, 0, dst, sizeof(dst));
	}

	/*
	 * Path D: dns_name_skip — walk past a name without decoding it.
	 */
	dns_name_skip(data, size, 0);

	return 0;
}
