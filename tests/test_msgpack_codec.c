/*
 * test_msgpack_codec.c — standalone unit test for the msgpack encode/decode
 * functions used by ircd/msgpack_link.c.
 *
 * Exercises round-trip correctness, malformed-input rejection, and
 * boundary cases for every codec path (fixstr / str8 / str16, nil origin,
 * single-param vs multi-param messages).
 *
 * Compile:
 *   gcc -std=c11 -Wall -Wextra -o test_msgpack_codec tests/test_msgpack_codec.c
 * Run:
 *   ./test_msgpack_codec
 *
 * Copyright (C) 2026 ophion development team
 * GPL-2.0-or-later
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- result tracking ---------------------------------------------------- */

static int _passed = 0;
static int _failed = 0;

static void
_ok(const char *name)
{
	_passed++;
	printf("  [\033[32mPASS\033[0m] %s\n", name);
}

static void
_fail(const char *name, const char *detail)
{
	_failed++;
	printf("  [\033[31mFAIL\033[0m] %s  (%s)\n", name, detail ? detail : "");
}

#define CHECK(name, cond) \
	do { if(cond) _ok(name); else _fail(name, #cond); } while(0)

#define CHECK_D(name, cond, detail) \
	do { if(cond) _ok(name); else _fail(name, detail); } while(0)

/* ---- msgpack constants --------------------------------------------------- */

#define MSGPACK_LINK_FRAME_HDR   4
#define MSGPACK_LINK_MAX_PAYLOAD 640
#define BUFSIZE                  512

/* ---- inline reimplementation of the codec (verbatim from msgpack_link.c) - */

static int
mp_encode_str(uint8_t *out, size_t out_cap, const char *s, size_t len)
{
	if(len <= 31) {
		if(1 + len > out_cap) return -1;
		out[0] = (uint8_t)(0xa0u | len);
		memcpy(out + 1, s, len);
		return (int)(1 + len);
	}
	if(len <= 255) {
		if(2 + len > out_cap) return -1;
		out[0] = 0xd9u;
		out[1] = (uint8_t)len;
		memcpy(out + 2, s, len);
		return (int)(2 + len);
	}
	if(len <= 65535) {
		if(3 + len > out_cap) return -1;
		out[0] = 0xdau;
		out[1] = (uint8_t)(len >> 8);
		out[2] = (uint8_t)(len & 0xffu);
		memcpy(out + 3, s, len);
		return (int)(3 + len);
	}
	return -1;
}

typedef struct {
	const char  *origin;
	const char  *cmd;
	const char  *para[15];
	size_t       n_para;   /* total including cmd at [0] */
} TestMsg;

static int
mp_encode_msg(uint8_t *out, size_t out_cap, const TestMsg *m)
{
	size_t pos = 0;

#define NEED(n)  do { if(pos + (size_t)(n) > out_cap) return -1; } while(0)
#define PUT1(b)  do { NEED(1); out[pos++] = (uint8_t)(b); } while(0)

	PUT1(0x93u);

	if(m->origin != NULL) {
		size_t olen = strlen(m->origin);
		int r = mp_encode_str(out + pos, out_cap - pos, m->origin, olen);
		if(r < 0) return -1;
		pos += (size_t)r;
	} else {
		PUT1(0xc0u);
	}

	{
		size_t clen = strlen(m->cmd);
		int r = mp_encode_str(out + pos, out_cap - pos, m->cmd, clen);
		if(r < 0) return -1;
		pos += (size_t)r;
	}

	size_t n_params = (m->n_para > 0) ? (m->n_para - 1) : 0;
	if(n_params > 15) n_params = 15;
	PUT1(0x90u | n_params);

	for(size_t i = 1; i <= n_params; i++) {
		const char *p    = m->para[i] ? m->para[i] : "";
		size_t      plen = strlen(p);
		int r = mp_encode_str(out + pos, out_cap - pos, p, plen);
		if(r < 0) return -1;
		pos += (size_t)r;
	}

#undef PUT1
#undef NEED
	return (int)pos;
}

static int
mp_decode_str(const uint8_t *buf, size_t buflen, size_t *pos,
              const char **out_s, size_t *out_len)
{
	if(*pos >= buflen) return -1;
	uint8_t tag = buf[(*pos)++];
	size_t  len;

	if((tag & 0xe0u) == 0xa0u)      len = tag & 0x1fu;
	else if(tag == 0xd9u) {
		if(*pos >= buflen) return -1;
		len = buf[(*pos)++];
	} else if(tag == 0xdau) {
		if(*pos + 2 > buflen) return -1;
		len = ((size_t)buf[*pos] << 8) | (size_t)buf[*pos + 1];
		*pos += 2;
	} else
		return -1;

	if(*pos + len > buflen) return -1;
	*out_s    = (const char *)(buf + *pos);
	*out_len  = len;
	*pos     += len;
	return 0;
}

static int
mp_decode_to_irc(const uint8_t *buf, size_t buflen,
                 char *out, size_t out_cap)
{
	size_t pos = 0;
	char  *p   = out;
	char  *end = out + out_cap - 2;

#define OUT_STR(s, l) do {                                           \
	if((size_t)((end) - (p)) < (l)) return -1;                  \
	memcpy(p, (s), (l));                                         \
	p += (l);                                                    \
} while(0)
#define OUT_CH(c) do { if(p >= end) return -1; *p++ = (char)(c); } while(0)

	if(pos >= buflen || buf[pos++] != 0x93u) return -1;

	if(pos >= buflen) return -1;
	if(buf[pos] == 0xc0u) {
		pos++;
	} else {
		const char *origin; size_t olen;
		if(mp_decode_str(buf, buflen, &pos, &origin, &olen) < 0) return -1;
		OUT_CH(':');
		OUT_STR(origin, olen);
		OUT_CH(' ');
	}

	{
		const char *cmd; size_t clen;
		if(mp_decode_str(buf, buflen, &pos, &cmd, &clen) < 0) return -1;
		OUT_STR(cmd, clen);
	}

	if(pos >= buflen) return -1;
	uint8_t pt = buf[pos++];
	if((pt & 0xf0u) != 0x90u) return -1;
	size_t n_params = pt & 0x0fu;

	for(size_t i = 0; i < n_params; i++) {
		const char *param; size_t plen;
		if(mp_decode_str(buf, buflen, &pos, &param, &plen) < 0) return -1;
		OUT_CH(' ');
		if(i == n_params - 1) OUT_CH(':');
		OUT_STR(param, plen);
	}

	*p++ = '\r';
	*p++ = '\n';

#undef OUT_STR
#undef OUT_CH
	return (int)(p - out);
}

/* ---- helpers ------------------------------------------------------------ */

static int
encode_frame(uint8_t *out, size_t out_cap, const TestMsg *m)
{
	if(out_cap < MSGPACK_LINK_FRAME_HDR + 4)
		return -1;
	int plen = mp_encode_msg(out + MSGPACK_LINK_FRAME_HDR,
	                         out_cap - MSGPACK_LINK_FRAME_HDR, m);
	if(plen <= 0) return -1;
	uint32_t u = (uint32_t)plen;
	out[0] = (uint8_t)(u >> 24);
	out[1] = (uint8_t)(u >> 16);
	out[2] = (uint8_t)(u >>  8);
	out[3] = (uint8_t)(u & 0xffu);
	return MSGPACK_LINK_FRAME_HDR + plen;
}

/* =========================================================================
 * Tests
 * ========================================================================= */

/* ---- mp_encode_str ------------------------------------------------------- */

static void
test_encode_str_fixstr(void)
{
	printf("\n[encode_str: fixstr]\n");
	uint8_t buf[64];

	/* Empty string → fixstr(0) = 0xa0 */
	int r = mp_encode_str(buf, sizeof(buf), "", 0);
	CHECK("fixstr empty: length == 1", r == 1);
	CHECK("fixstr empty: tag == 0xa0", buf[0] == 0xa0u);

	/* 1-byte string */
	r = mp_encode_str(buf, sizeof(buf), "X", 1);
	CHECK("fixstr 1: length == 2", r == 2);
	CHECK("fixstr 1: tag == 0xa1", buf[0] == 0xa1u);
	CHECK("fixstr 1: data correct", buf[1] == 'X');

	/* 31-byte string (max fixstr) */
	char s31[32];
	memset(s31, 'A', 31);
	s31[31] = '\0';
	r = mp_encode_str(buf, sizeof(buf), s31, 31);
	CHECK("fixstr 31: length == 32", r == 32);
	CHECK("fixstr 31: tag == 0xbf", buf[0] == 0xbfu);
	CHECK("fixstr 31: data correct", memcmp(buf + 1, s31, 31) == 0);

	/* Buffer too small → -1 */
	r = mp_encode_str(buf, 1, "AB", 2);  /* needs 3 bytes */
	CHECK("fixstr overflow: returns -1", r == -1);
}

static void
test_encode_str_str8(void)
{
	printf("\n[encode_str: str8]\n");
	uint8_t buf[260];

	/* 32-byte string (first str8) */
	char s32[33];
	memset(s32, 'B', 32);
	s32[32] = '\0';
	int r = mp_encode_str(buf, sizeof(buf), s32, 32);
	CHECK("str8 32: length == 34", r == 34);
	CHECK("str8 32: tag == 0xd9", buf[0] == 0xd9u);
	CHECK("str8 32: len byte == 32", buf[1] == 32);
	CHECK("str8 32: data correct", memcmp(buf + 2, s32, 32) == 0);

	/* 255-byte string (max str8) */
	char s255[256];
	memset(s255, 'C', 255);
	s255[255] = '\0';
	r = mp_encode_str(buf, sizeof(buf), s255, 255);
	CHECK("str8 255: length == 257", r == 257);
	CHECK("str8 255: tag == 0xd9", buf[0] == 0xd9u);
	CHECK("str8 255: len byte == 255", buf[1] == 255u);
}

static void
test_encode_str_str16(void)
{
	printf("\n[encode_str: str16]\n");
	uint8_t *buf = malloc(65540);
	assert(buf != NULL);

	/* 256-byte string (first str16) */
	char s256[257];
	memset(s256, 'D', 256);
	s256[256] = '\0';
	int r = mp_encode_str(buf, 65540, s256, 256);
	CHECK("str16 256: length == 259", r == 259);
	CHECK("str16 256: tag == 0xda", buf[0] == 0xdau);
	CHECK("str16 256: len hi == 0x01", buf[1] == 0x01u);
	CHECK("str16 256: len lo == 0x00", buf[2] == 0x00u);
	CHECK("str16 256: data correct", memcmp(buf + 3, s256, 256) == 0);

	free(buf);
}

/* ---- mp_encode_msg ------------------------------------------------------- */

static void
test_encode_msg_nil_origin(void)
{
	printf("\n[encode_msg: nil origin]\n");
	uint8_t buf[256];

	TestMsg m = {
		.origin = NULL,
		.cmd    = "PING",
		.para   = { "PING", "token" },
		.n_para = 2,
	};
	int r = mp_encode_msg(buf, sizeof(buf), &m);
	CHECK("nil-origin: returns > 0", r > 0);
	CHECK("nil-origin: starts with fixarray(3) 0x93", buf[0] == 0x93u);
	CHECK("nil-origin: second byte is nil 0xc0",       buf[1] == 0xc0u);
}

static void
test_encode_msg_with_origin(void)
{
	printf("\n[encode_msg: with origin]\n");
	uint8_t buf[256];

	TestMsg m = {
		.origin = "hub.test",
		.cmd    = "PRIVMSG",
		.para   = { "PRIVMSG", "#chan", "hello world" },
		.n_para = 3,
	};
	int r = mp_encode_msg(buf, sizeof(buf), &m);
	CHECK("with-origin: returns > 0", r > 0);
	CHECK("with-origin: starts with 0x93",  buf[0] == 0x93u);
	/* Origin is 8 bytes → fixstr tag = 0xa0|8 = 0xa8 */
	CHECK("with-origin: fixstr tag for origin", buf[1] == 0xa8u);
	CHECK("with-origin: origin data correct",
	      memcmp(buf + 2, "hub.test", 8) == 0);
}

static void
test_encode_msg_no_params(void)
{
	printf("\n[encode_msg: no params]\n");
	uint8_t buf[64];

	TestMsg m = {
		.origin = NULL,
		.cmd    = "QUIT",
		.para   = { "QUIT" },
		.n_para = 1,
	};
	int r = mp_encode_msg(buf, sizeof(buf), &m);
	CHECK("no-params: returns > 0", r > 0);
	/* After fixarray(3), nil, "QUIT" fixstr, we expect fixarray(0) = 0x90 */
	/* buf[0]=0x93, buf[1]=0xc0(nil), then "QUIT" fixstr, then fixarray(0) */
	int params_pos = 2 + 1 + (int)strlen("QUIT");  /* nil + tag + "QUIT" */
	CHECK("no-params: params array = fixarray(0)",
	      (size_t)params_pos < sizeof(buf) && buf[params_pos] == 0x90u);
}

static void
test_encode_msg_overflow(void)
{
	printf("\n[encode_msg: buffer overflow]\n");
	uint8_t buf[4];  /* intentionally tiny */

	TestMsg m = {
		.origin = "hub.test",
		.cmd    = "PRIVMSG",
		.para   = { "PRIVMSG", "#chan", "hi" },
		.n_para = 3,
	};
	int r = mp_encode_msg(buf, sizeof(buf), &m);
	CHECK("overflow: returns -1 on tiny buffer", r == -1);
}

/* ---- round-trip tests ---------------------------------------------------- */

static void
test_roundtrip_basic(void)
{
	printf("\n[round-trip: basic PRIVMSG]\n");
	uint8_t  enc[MSGPACK_LINK_MAX_PAYLOAD];
	char     irc[BUFSIZE + 4];

	TestMsg m = {
		.origin = "hub.test",
		.cmd    = "PRIVMSG",
		.para   = { "PRIVMSG", "#general", "Hello world" },
		.n_para = 3,
	};
	int plen = mp_encode_msg(enc, sizeof(enc), &m);
	CHECK("rt-basic: encode succeeds", plen > 0);

	int ilen = mp_decode_to_irc(enc, (size_t)plen, irc, sizeof(irc));
	CHECK("rt-basic: decode succeeds", ilen > 0);

	/* Reconstructed line must end with \r\n */
	CHECK("rt-basic: ends with CRLF",
	      ilen >= 2 && irc[ilen-2] == '\r' && irc[ilen-1] == '\n');

	/* Must contain origin, command, and params */
	irc[ilen] = '\0';
	CHECK("rt-basic: origin present", strstr(irc, ":hub.test") != NULL);
	CHECK("rt-basic: command present", strstr(irc, "PRIVMSG") != NULL);
	CHECK("rt-basic: channel present", strstr(irc, "#general") != NULL);
	CHECK("rt-basic: trailing param with ':'", strstr(irc, ":Hello world") != NULL);
}

static void
test_roundtrip_nil_origin(void)
{
	printf("\n[round-trip: nil origin (no prefix)]\n");
	uint8_t  enc[MSGPACK_LINK_MAX_PAYLOAD];
	char     irc[BUFSIZE + 4];

	TestMsg m = {
		.origin = NULL,
		.cmd    = "PING",
		.para   = { "PING", "mytoken" },
		.n_para = 2,
	};
	int plen = mp_encode_msg(enc, sizeof(enc), &m);
	CHECK("rt-nil: encode succeeds", plen > 0);

	int ilen = mp_decode_to_irc(enc, (size_t)plen, irc, sizeof(irc));
	CHECK("rt-nil: decode succeeds", ilen > 0);

	irc[ilen] = '\0';
	/* Line must NOT start with ':' (no origin prefix) */
	CHECK("rt-nil: no leading colon (no origin)", irc[0] != ':');
	CHECK("rt-nil: command present", strstr(irc, "PING") != NULL);
	CHECK("rt-nil: param present with ':'", strstr(irc, ":mytoken") != NULL);
}

static void
test_roundtrip_many_params(void)
{
	printf("\n[round-trip: SJOIN with many params]\n");
	uint8_t  enc[MSGPACK_LINK_MAX_PAYLOAD];
	char     irc[BUFSIZE + 4];

	TestMsg m = {
		.origin = "001",
		.cmd    = "SJOIN",
		.para   = {
			"SJOIN",
			"1700000000",
			"#test",
			"+nt",
			"@001AAAAAB 001AAAAAC 001AAAAAD",
		},
		.n_para = 5,
	};
	int plen = mp_encode_msg(enc, sizeof(enc), &m);
	CHECK("rt-sjoin: encode succeeds", plen > 0);

	int ilen = mp_decode_to_irc(enc, (size_t)plen, irc, sizeof(irc));
	CHECK("rt-sjoin: decode succeeds", ilen > 0);

	irc[ilen] = '\0';
	CHECK("rt-sjoin: origin present",      strstr(irc, ":001")          != NULL);
	CHECK("rt-sjoin: command present",     strstr(irc, "SJOIN")         != NULL);
	CHECK("rt-sjoin: channel present",     strstr(irc, "#test")         != NULL);
	CHECK("rt-sjoin: members in trailing", strstr(irc, "@001AAAAAB")    != NULL);
}

static void
test_roundtrip_str8_origin(void)
{
	printf("\n[round-trip: str8 origin (len > 31)]\n");
	uint8_t  enc[MSGPACK_LINK_MAX_PAYLOAD];
	char     irc[BUFSIZE + 4];

	/* 40-char server name forces str8 encoding for origin */
	char long_origin[41];
	memset(long_origin, 'x', 39);
	memcpy(long_origin, "srv.", 4);
	long_origin[40] = '\0';

	TestMsg m = {
		.origin = long_origin,
		.cmd    = "NOTICE",
		.para   = { "NOTICE", "user", "test message" },
		.n_para = 3,
	};
	int plen = mp_encode_msg(enc, sizeof(enc), &m);
	CHECK("rt-str8: encode succeeds", plen > 0);
	/* str8 tag for origin */
	CHECK("rt-str8: origin uses str8 tag (0xd9)", enc[1] == 0xd9u);

	int ilen = mp_decode_to_irc(enc, (size_t)plen, irc, sizeof(irc));
	CHECK("rt-str8: decode succeeds", ilen > 0);

	irc[ilen] = '\0';
	CHECK("rt-str8: long origin present", strstr(irc, long_origin) != NULL);
}

/* ---- decode error cases -------------------------------------------------- */

static void
test_decode_errors(void)
{
	printf("\n[decode: malformed input rejection]\n");
	char irc[BUFSIZE + 4];

	/* Empty buffer */
	CHECK("decode-err: empty buffer → -1",
	      mp_decode_to_irc(NULL, 0, irc, sizeof(irc)) == -1);

	/* Wrong array tag (fixarray(2) instead of fixarray(3)) */
	uint8_t bad_array[] = { 0x92u, 0xc0u, 0xa4u, 'P','I','N','G', 0x90u };
	CHECK("decode-err: wrong array tag → -1",
	      mp_decode_to_irc(bad_array, sizeof(bad_array), irc, sizeof(irc)) == -1);

	/* Truncated payload (only header byte) */
	uint8_t truncated[] = { 0x93u };
	CHECK("decode-err: truncated → -1",
	      mp_decode_to_irc(truncated, sizeof(truncated), irc, sizeof(irc)) == -1);

	/* Wrong type in origin position (int, not str/nil) */
	uint8_t bad_origin[] = { 0x93u, 0x01u /* positive fixint, not str/nil */ };
	CHECK("decode-err: non-str origin → -1",
	      mp_decode_to_irc(bad_origin, sizeof(bad_origin), irc, sizeof(irc)) == -1);

	/* Str length overflows buffer */
	uint8_t overlong[] = {
		0x93u,
		0xc0u,          /* nil origin */
		0xd9u, 0xffu,   /* str8 len=255 but no data follows */
	};
	CHECK("decode-err: str length overflow → -1",
	      mp_decode_to_irc(overlong, sizeof(overlong), irc, sizeof(irc)) == -1);

	/* Params array tag is not fixarray */
	uint8_t bad_params[] = {
		0x93u,
		0xc0u,          /* nil origin */
		0xa4u, 'P','I','N','G',  /* fixstr "PING" */
		0xdcu,          /* array16 tag — not fixarray */
	};
	CHECK("decode-err: non-fixarray params → -1",
	      mp_decode_to_irc(bad_params, sizeof(bad_params), irc, sizeof(irc)) == -1);
}

/* ---- frame header tests -------------------------------------------------- */

static void
test_frame_header(void)
{
	printf("\n[frame header: encode_frame]\n");
	uint8_t buf[MSGPACK_LINK_MAX_PAYLOAD + MSGPACK_LINK_FRAME_HDR];

	TestMsg m = {
		.origin = "hub.test",
		.cmd    = "PING",
		.para   = { "PING", "tok" },
		.n_para = 2,
	};
	int flen = encode_frame(buf, sizeof(buf), &m);
	CHECK("frame-hdr: encode_frame returns > 0", flen > 0);

	/* Parse the 4-byte BE length */
	uint32_t hdr_len =
		((uint32_t)buf[0] << 24) |
		((uint32_t)buf[1] << 16) |
		((uint32_t)buf[2] <<  8) |
		((uint32_t)buf[3]);

	CHECK("frame-hdr: header length plausible (4–640)",
	      hdr_len >= 4 && hdr_len <= 640);
	CHECK("frame-hdr: total frame length matches header",
	      (int)(MSGPACK_LINK_FRAME_HDR + hdr_len) == flen);
	CHECK("frame-hdr: payload starts with fixarray(3)",
	      buf[MSGPACK_LINK_FRAME_HDR] == 0x93u);
}

static void
test_frame_roundtrip(void)
{
	printf("\n[frame round-trip]\n");
	uint8_t  buf[MSGPACK_LINK_MAX_PAYLOAD + MSGPACK_LINK_FRAME_HDR];
	char     irc[BUFSIZE + 4];

	TestMsg m = {
		.origin = "leaf.test",
		.cmd    = "TMODE",
		.para   = { "TMODE", "1700000001", "#chan", "+o", "someuser" },
		.n_para = 5,
	};
	int flen = encode_frame(buf, sizeof(buf), &m);
	CHECK("frame-rt: encode_frame succeeds", flen > MSGPACK_LINK_FRAME_HDR);

	uint32_t payload_len =
		((uint32_t)buf[0] << 24) |
		((uint32_t)buf[1] << 16) |
		((uint32_t)buf[2] <<  8) |
		((uint32_t)buf[3]);

	int ilen = mp_decode_to_irc(buf + MSGPACK_LINK_FRAME_HDR,
	                            (size_t)payload_len,
	                            irc, sizeof(irc));
	CHECK("frame-rt: decode succeeds", ilen > 0);

	irc[ilen] = '\0';
	CHECK("frame-rt: origin present",  strstr(irc, ":leaf.test") != NULL);
	CHECK("frame-rt: TMODE present",   strstr(irc, "TMODE")      != NULL);
	CHECK("frame-rt: channel present", strstr(irc, "#chan")       != NULL);
	CHECK("frame-rt: ends with CRLF",
	      ilen >= 2 && irc[ilen-2] == '\r' && irc[ilen-1] == '\n');
}

/* ---- multiple consecutive frames ---------------------------------------- */

static void
test_multiple_frames(void)
{
	printf("\n[multiple consecutive frames]\n");
	static uint8_t  stream[4096];
	size_t          pos = 0;

	const char *origins[] = { "s1.test", NULL,      "s3.test" };
	const char *cmds[]    = { "EUID",    "PING",     "SJOIN"  };

	TestMsg msgs[3] = {
		{
			.origin = "s1.test",
			.cmd    = "EUID",
			.para   = { "EUID", "nick1", "1", "1700000000",
			            "user", "host.test", "1.2.3.4",
			            "001AAAAAB", "0", "*", "0", ":Real Name" },
			.n_para = 12,
		},
		{
			.origin = NULL,
			.cmd    = "PING",
			.para   = { "PING", "001" },
			.n_para = 2,
		},
		{
			.origin = "s3.test",
			.cmd    = "SJOIN",
			.para   = { "SJOIN", "1700000000", "#chat", "+nt", ":001AAAAAB" },
			.n_para = 5,
		},
	};
	(void)origins; (void)cmds;

	/* Encode all three frames into stream[]. */
	for(int i = 0; i < 3; i++) {
		int r = encode_frame(stream + pos, sizeof(stream) - pos, &msgs[i]);
		CHECK("multi: encode frame succeeds", r > 0);
		pos += (size_t)r;
	}

	/* Decode all three frames sequentially. */
	size_t rpos = 0;
	char   irc[BUFSIZE + 4];
	int    decoded = 0;
	while(rpos + 4 <= pos) {
		uint32_t fl =
			((uint32_t)stream[rpos + 0] << 24) |
			((uint32_t)stream[rpos + 1] << 16) |
			((uint32_t)stream[rpos + 2] <<  8) |
			((uint32_t)stream[rpos + 3]);
		if(rpos + 4 + fl > pos) break;
		int ilen = mp_decode_to_irc(stream + rpos + 4, fl,
		                            irc, sizeof(irc));
		CHECK("multi: decoded line valid", ilen > 0);
		rpos += 4 + fl;
		decoded++;
	}
	CHECK("multi: exactly 3 frames decoded", decoded == 3);
	CHECK("multi: consumed all bytes", rpos == pos);
}

/* =========================================================================
 * Main
 * ========================================================================= */

int
main(void)
{
	printf("Ophion msgpack codec unit tests\n");
	printf("================================\n");

	test_encode_str_fixstr();
	test_encode_str_str8();
	test_encode_str_str16();

	test_encode_msg_nil_origin();
	test_encode_msg_with_origin();
	test_encode_msg_no_params();
	test_encode_msg_overflow();

	test_roundtrip_basic();
	test_roundtrip_nil_origin();
	test_roundtrip_many_params();
	test_roundtrip_str8_origin();

	test_decode_errors();

	test_frame_header();
	test_frame_roundtrip();
	test_multiple_frames();

	printf("\n================================\n");
	printf("Results: %d/%d passed", _passed, _passed + _failed);
	if(_failed)
		printf(", \033[31m%d failed\033[0m", _failed);
	else
		printf(", \033[32mall pass\033[0m");
	printf("\n");

	return _failed ? 1 : 0;
}
