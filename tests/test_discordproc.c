/*
 * test_discordproc.c - unit tests for discordproc.c helper functions.
 *
 * Exercises the three independently testable static functions without
 * requiring a running ircd:
 *
 *   §1  pct_encode   percent-encode for wire protocol transport
 *   §2  pct_decode   percent-decode in-place
 *   §3  pct roundtrip  encode → decode must recover the original
 *   §4  discord_sanitise_nick  Discord username → IRC nick
 *
 * Build (standalone, needs only libc):
 *   cc -Wall -Wextra -o test_discordproc tests/test_discordproc.c && \
 *   ./test_discordproc
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Minimal test harness (same as test_timed_extban.c)
 * ---------------------------------------------------------------------- */

static int _failures = 0;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
			_failures++; \
		} \
	} while (0)

#define SECTION(name) \
	{ int _before = _failures; const char *_sname = (name);

#define END_SECTION \
	printf("  %-55s %s\n", _sname, _failures == _before ? "pass" : "FAIL"); }

/* -------------------------------------------------------------------------
 * Functions under test — copied verbatim from ircd/discordproc.c so that
 * this file compiles without any ircd headers.
 * ---------------------------------------------------------------------- */

#define DISCORD_NICK_LEN  30

/*
 * pct_encode - percent-encode a string for safe transport in our line
 * protocol.  Only spaces, newlines, carriage returns, and '%' itself are
 * encoded; everything else is left as-is.
 */
static void
pct_encode(const char *src, char *dst, size_t dstsz)
{
	size_t out = 0;

	while (*src && out + 4 < dstsz)
	{
		unsigned char ch = (unsigned char)*src;
		if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '%')
		{
			dst[out++] = '%';
			dst[out++] = "0123456789ABCDEF"[ch >> 4];
			dst[out++] = "0123456789ABCDEF"[ch & 0xF];
		}
		else
		{
			dst[out++] = ch;
		}
		src++;
	}
	dst[out] = '\0';
}

static int
hex_val(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return 0;
}

/*
 * pct_decode - decode a percent-encoded string in place.
 */
static void
pct_decode(char *s)
{
	char *rd = s, *wr = s;

	while (*rd)
	{
		if (*rd == '%' && rd[1] && rd[2])
		{
			*wr++ = (char)((hex_val(rd[1]) << 4) | hex_val(rd[2]));
			rd += 3;
		}
		else
		{
			*wr++ = *rd++;
		}
	}
	*wr = '\0';
}

/*
 * discord_sanitise_nick - turn a Discord username into a valid IRC nick.
 * Spaces become underscores; non-ASCII and characters not valid in IRC
 * nicks are stripped.  The result is at most DISCORD_NICK_LEN chars.
 */
static void
discord_sanitise_nick(const char *src, char *dst, size_t dstsz)
{
	size_t max = dstsz - 1;
	size_t out = 0;

	if (max > DISCORD_NICK_LEN)
		max = DISCORD_NICK_LEN;

	/* A nick must not start with a digit or '-'. */
	if (*src == '-' || (*src >= '0' && *src <= '9'))
		dst[out++] = '_';

	while (*src && out < max)
	{
		unsigned char ch = (unsigned char)*src;
		if (ch == ' ')
			dst[out++] = '_';
		else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
			 (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
			 ch == '[' || ch == ']' || ch == '\\' || ch == '`' ||
			 ch == '^' || ch == '{' || ch == '|' || ch == '}')
			dst[out++] = ch;
		/* else skip */
		src++;
	}

	if (out == 0)
	{
		/* Fall back — strlcpy not available standalone; use strncpy */
		strncpy(dst, "Discord_User", dstsz - 1);
		dst[dstsz - 1] = '\0';
		return;
	}

	dst[out] = '\0';
}

/* -------------------------------------------------------------------------
 * §1  pct_encode
 * ---------------------------------------------------------------------- */

static void
test_pct_encode(void)
{
	char out[256];

	SECTION("§1  encode: plain ASCII — unchanged")
		pct_encode("hello", out, sizeof out);
		CHECK(strcmp(out, "hello") == 0);
	END_SECTION

	SECTION("§1  encode: space → %20")
		pct_encode("hello world", out, sizeof out);
		CHECK(strcmp(out, "hello%20world") == 0);
	END_SECTION

	SECTION("§1  encode: newline → %0A")
		pct_encode("line1\nline2", out, sizeof out);
		CHECK(strcmp(out, "line1%0Aline2") == 0);
	END_SECTION

	SECTION("§1  encode: carriage return → %0D")
		pct_encode("line\r", out, sizeof out);
		CHECK(strcmp(out, "line%0D") == 0);
	END_SECTION

	SECTION("§1  encode: percent sign → %25")
		pct_encode("100%", out, sizeof out);
		CHECK(strcmp(out, "100%25") == 0);
	END_SECTION

	SECTION("§1  encode: multiple special chars")
		pct_encode("50% off\nnow", out, sizeof out);
		CHECK(strcmp(out, "50%25%20off%0Anow") == 0);
	END_SECTION

	SECTION("§1  encode: empty string → empty")
		pct_encode("", out, sizeof out);
		CHECK(strcmp(out, "") == 0);
	END_SECTION

	SECTION("§1  encode: IRC message with colon — colon not encoded")
		pct_encode(":hello there", out, sizeof out);
		CHECK(strcmp(out, ":hello%20there") == 0);
	END_SECTION

	SECTION("§1  encode: non-ASCII bytes left as-is")
		/* UTF-8 'é' = 0xC3 0xA9; neither byte is space/newline/cr/% */
		const char utf8[] = { (char)0xC3, (char)0xA9, 0 };
		pct_encode(utf8, out, sizeof out);
		CHECK(out[0] == (char)0xC3 && out[1] == (char)0xA9 && out[2] == '\0');
	END_SECTION

	SECTION("§1  encode: output buffer just large enough")
		/* "a " → "a%20" = 4 chars + NUL = 5 bytes.
		 * The guard is `out + 4 < dstsz`, so encoding a special char
		 * at position `out` requires dstsz > out + 4.  After writing 'a'
		 * (out=1), we need dstsz > 5, i.e., at least 6 bytes. */
		char small[6];
		pct_encode("a ", small, sizeof small);
		CHECK(strcmp(small, "a%20") == 0);
	END_SECTION

	SECTION("§1  encode: output truncated when buffer too small")
		/* The guard is `out + 4 < dstsz`.  With dstsz=3 it requires
		 * out < -1, which is never true, so nothing is written and the
		 * result is an empty NUL-terminated string. */
		char tiny[3];
		pct_encode("a b", tiny, sizeof tiny);
		CHECK(tiny[0] == '\0');
	END_SECTION
}

/* -------------------------------------------------------------------------
 * §2  pct_decode
 * ---------------------------------------------------------------------- */

static void
test_pct_decode(void)
{
	char buf[256];

	SECTION("§2  decode: plain ASCII — unchanged")
		strcpy(buf, "hello");
		pct_decode(buf);
		CHECK(strcmp(buf, "hello") == 0);
	END_SECTION

	SECTION("§2  decode: %20 → space")
		strcpy(buf, "hello%20world");
		pct_decode(buf);
		CHECK(strcmp(buf, "hello world") == 0);
	END_SECTION

	SECTION("§2  decode: %0A → newline")
		strcpy(buf, "line1%0Aline2");
		pct_decode(buf);
		CHECK(buf[5] == '\n');
		CHECK(strcmp(buf, "line1\nline2") == 0);
	END_SECTION

	SECTION("§2  decode: %25 → percent")
		strcpy(buf, "100%25");
		pct_decode(buf);
		CHECK(strcmp(buf, "100%") == 0);
	END_SECTION

	SECTION("§2  decode: lowercase hex accepted")
		strcpy(buf, "%2f");
		pct_decode(buf);
		CHECK(buf[0] == '/');
	END_SECTION

	SECTION("§2  decode: trailing lone percent — left as-is")
		strcpy(buf, "abc%");
		pct_decode(buf);
		CHECK(strcmp(buf, "abc%") == 0);
	END_SECTION

	SECTION("§2  decode: percent with only one following char — left as-is")
		strcpy(buf, "abc%2");
		pct_decode(buf);
		CHECK(strcmp(buf, "abc%2") == 0);
	END_SECTION

	SECTION("§2  decode: empty string — unchanged")
		strcpy(buf, "");
		pct_decode(buf);
		CHECK(strcmp(buf, "") == 0);
	END_SECTION

	SECTION("§2  decode: consecutive encoded chars")
		strcpy(buf, "%20%20%20");
		pct_decode(buf);
		CHECK(strcmp(buf, "   ") == 0);
	END_SECTION
}

/* -------------------------------------------------------------------------
 * §3  pct roundtrip
 * ---------------------------------------------------------------------- */

static void
test_pct_roundtrip(void)
{
	char encoded[512];
	char decoded[512];

#define ROUNDTRIP(original) \
	do { \
		pct_encode((original), encoded, sizeof encoded); \
		strcpy(decoded, encoded); \
		pct_decode(decoded); \
		CHECK(strcmp(decoded, (original)) == 0); \
	} while (0)

	SECTION("§3  roundtrip: plain text")
		ROUNDTRIP("hello world");
	END_SECTION

	SECTION("§3  roundtrip: text with newline")
		ROUNDTRIP("line1\nline2");
	END_SECTION

	SECTION("§3  roundtrip: text with CR+LF")
		ROUNDTRIP("line\r\n");
	END_SECTION

	SECTION("§3  roundtrip: text with percent")
		ROUNDTRIP("50% discount");
	END_SECTION

	SECTION("§3  roundtrip: IRC-like message")
		ROUNDTRIP(":nick!user@host PRIVMSG #chan :hello there");
	END_SECTION

	SECTION("§3  roundtrip: only special chars")
		ROUNDTRIP("  \n\r%% ");
	END_SECTION

	SECTION("§3  roundtrip: empty string")
		ROUNDTRIP("");
	END_SECTION

#undef ROUNDTRIP
}

/* -------------------------------------------------------------------------
 * §4  discord_sanitise_nick
 * ---------------------------------------------------------------------- */

static void
test_sanitise_nick(void)
{
	char out[64];

	SECTION("§4  sanitise: plain alphanumeric — unchanged")
		discord_sanitise_nick("alice", out, sizeof out);
		CHECK(strcmp(out, "alice") == 0);
	END_SECTION

	SECTION("§4  sanitise: spaces become underscores")
		discord_sanitise_nick("john doe", out, sizeof out);
		CHECK(strcmp(out, "john_doe") == 0);
	END_SECTION

	SECTION("§4  sanitise: leading digit gets underscore prefix")
		discord_sanitise_nick("1337hax0r", out, sizeof out);
		CHECK(out[0] == '_');
		CHECK(strncmp(out + 1, "1337hax0r", 9) == 0);
	END_SECTION

	SECTION("§4  sanitise: leading hyphen gets underscore prefix")
		discord_sanitise_nick("-bot", out, sizeof out);
		CHECK(out[0] == '_');
	END_SECTION

	SECTION("§4  sanitise: non-ASCII characters stripped")
		discord_sanitise_nick("caf\xc3\xa9", out, sizeof out); /* café */
		CHECK(strcmp(out, "caf") == 0);
	END_SECTION

	SECTION("§4  sanitise: IRC special chars preserved ([]\\`^{|})")
		discord_sanitise_nick("user[test]", out, sizeof out);
		CHECK(strcmp(out, "user[test]") == 0);
	END_SECTION

	SECTION("§4  sanitise: all invalid chars → fallback Discord_User")
		discord_sanitise_nick("\xc3\xa9\xc3\xa0", out, sizeof out);
		CHECK(strcmp(out, "Discord_User") == 0);
	END_SECTION

	SECTION("§4  sanitise: empty string → fallback Discord_User")
		discord_sanitise_nick("", out, sizeof out);
		CHECK(strcmp(out, "Discord_User") == 0);
	END_SECTION

	SECTION("§4  sanitise: exactly DISCORD_NICK_LEN chars — no truncation")
		/* Build a 30-char all-alpha string */
		char long_nick[DISCORD_NICK_LEN + 1];
		memset(long_nick, 'a', DISCORD_NICK_LEN);
		long_nick[DISCORD_NICK_LEN] = '\0';
		discord_sanitise_nick(long_nick, out, sizeof out);
		CHECK(strlen(out) == DISCORD_NICK_LEN);
	END_SECTION

	SECTION("§4  sanitise: longer than DISCORD_NICK_LEN — truncated")
		char too_long[64];
		memset(too_long, 'a', 63);
		too_long[63] = '\0';
		discord_sanitise_nick(too_long, out, sizeof out);
		CHECK(strlen(out) == DISCORD_NICK_LEN);
	END_SECTION

	SECTION("§4  sanitise: hyphen and underscore in middle allowed")
		discord_sanitise_nick("cool-bot_v2", out, sizeof out);
		CHECK(strcmp(out, "cool-bot_v2") == 0);
	END_SECTION

	SECTION("§4  sanitise: mixed valid/invalid chars")
		/* "Ångström" — 'A' kept, non-ASCII stripped, 'ngstr' kept,
		 * '\xc3\xb8' (ø) stripped, 'm' kept */
		discord_sanitise_nick("A\xc3\x85ngstr\xc3\xb8m", out, sizeof out);
		CHECK(out[0] == 'A');
		CHECK(strstr(out, "ngstr") != NULL);
	END_SECTION
}

/* -------------------------------------------------------------------------
 * main
 * ---------------------------------------------------------------------- */

int
main(void)
{
	printf("discordproc unit tests\n\n");

	test_pct_encode();
	test_pct_decode();
	test_pct_roundtrip();
	test_sanitise_nick();

	printf("\n%s  (%d failure%s)\n",
	       _failures == 0 ? "ALL PASS" : "FAILED",
	       _failures, _failures == 1 ? "" : "s");

	return _failures == 0 ? 0 : 1;
}
