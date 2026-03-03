/*
 * test_timed_extban.c - unit tests for the $t timed extban core logic.
 *
 * Exercises four independently testable pieces without requiring a
 * running ircd:
 *
 *   §1  Duration rewrite   $t:SECS:mask → $t:ABS_TS:mask
 *   §2  expire_at parse    banstr → Ban.expire_at
 *   §3  Expiry check       eb_timed semantics (past / future / invalid)
 *   §4  Reaper parse       access_list sweep (expire_channel_bans logic)
 *
 * Build (standalone, needs only libc):
 *   cc -Wall -Wextra -o test_timed_extban tests/test_timed_extban.c && \
 *   ./test_timed_extban
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>

/* -------------------------------------------------------------------------
 * Minimal test harness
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
	printf("  %-50s %s\n", _sname, _failures == _before ? "pass" : "FAIL"); }

/* -------------------------------------------------------------------------
 * §1  Duration-rewrite logic
 *
 * Replicates the chm_ban rewrite block:
 *   input  "$t:SECS:inner"  → output  "$t:ABS_TS:inner"
 *   invalid inputs           → output unchanged (returns 0)
 * ---------------------------------------------------------------------- */

/* Returns 1 if mask was rewritten into out, 0 if no rewrite was needed. */
static int
timed_extban_rewrite(const char *mask, time_t now,
                     char *out, size_t outlen)
{
	if (strncasecmp(mask, "$t:", 3) != 0)
		return 0;

	const char *p = mask + 3;
	char *endptr;
	unsigned long dur = strtoul(p, &endptr, 10);

	if (dur == 0 || endptr == p || *endptr != ':')
		return 0;
	if (dur > (unsigned long)(60 * 60 * 24 * 365))
		return 0;

	time_t abs_ts = now + (time_t)dur;
	int n = snprintf(out, outlen, "$t:%lu:%s", (unsigned long)abs_ts, endptr + 1);
	return (n > 0 && (size_t)n < outlen) ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * §2  expire_at parse logic
 *
 * Replicates the add_id block that populates Ban->expire_at.
 * ---------------------------------------------------------------------- */

static time_t
parse_expire_at(const char *banstr)
{
	if (strncasecmp(banstr, "$t:", 3) != 0)
		return 0;
	char *ep;
	unsigned long ts = strtoul(banstr + 3, &ep, 10);
	if (ts == 0 || ep == banstr + 3 || *ep != ':')
		return 0;
	return (time_t)ts;
}

/* -------------------------------------------------------------------------
 * §3  eb_timed semantics (expired / active / invalid)
 *
 * The real eb_timed returns EXTBAN_MATCH / EXTBAN_NOMATCH / EXTBAN_INVALID.
 * We use plain ints here to avoid pulling in channel.h.
 * ---------------------------------------------------------------------- */

#define EB_MATCH    1
#define EB_NOMATCH  0
#define EB_INVALID -1

/*
 * timed_extban_check - determine whether a $t: banstr is active, expired,
 * or invalid, given a simulated current time `now`.
 *
 * Does NOT test the inner-mask matching (client_matches_mask) — that is
 * tested end-to-end in the integration test suite.  This tests the timestamp
 * and format validation which is entirely self-contained.
 */
static int
timed_extban_check(const char *data, time_t now)
{
	char ts_buf[24];
	const char *colon;
	size_t ts_len;
	time_t expire_at;
	const char *inner;

	if (data == NULL)
		return EB_INVALID;

	colon = strchr(data, ':');
	if (colon == NULL || colon == data)
		return EB_INVALID;

	ts_len = (size_t)(colon - data);
	if (ts_len >= sizeof(ts_buf))
		return EB_INVALID;

	memcpy(ts_buf, data, ts_len);
	ts_buf[ts_len] = '\0';
	expire_at = (time_t)strtoul(ts_buf, NULL, 10);
	if (expire_at == 0)
		return EB_INVALID;

	if (now >= expire_at)
		return EB_NOMATCH;   /* expired — ban no longer matches */

	inner = colon + 1;
	if (*inner == '\0')
		return EB_INVALID;

	return EB_MATCH;   /* active — would then match inner mask */
}

/* -------------------------------------------------------------------------
 * §4  Access-list reaper parse logic
 *
 * Replicates the expire_channel_bans() loop over chptr->access_list:
 *   returns 1 if the access entry mask has expired and should be deleted,
 *   0 if it should be kept (non-$t:, invalid, or not yet expired).
 * ---------------------------------------------------------------------- */

static int
access_mask_should_reap(const char *mask, time_t now)
{
	if (strncasecmp(mask, "$t:", 3) != 0)
		return 0;

	char *ep;
	unsigned long ts = strtoul(mask + 3, &ep, 10);
	if (ts == 0 || ep == mask + 3 || *ep != ':')
		return 0;

	return now >= (time_t)ts;
}

/* -------------------------------------------------------------------------
 * Main
 * ---------------------------------------------------------------------- */

int
main(void)
{
	time_t now = (time_t)1735689600; /* 2025-01-01 00:00:00 UTC — fixed */
	char buf[256];

	printf("timed extban unit tests\n");
	printf("reference time: %lu\n\n", (unsigned long)now);

	/* -----------------------------------------------------------------
	 * §1  Duration rewrite
	 * -------------------------------------------------------------- */
	SECTION("§1  rewrite: valid 5-second ban")
		int ok = timed_extban_rewrite("$t:5:nick!*@*", now, buf, sizeof buf);
		char expected[256];
		snprintf(expected, sizeof expected, "$t:%lu:nick!*@*", (unsigned long)(now + 5));
		CHECK(ok == 1);
		CHECK(strcmp(buf, expected) == 0);
	END_SECTION

	SECTION("§1  rewrite: maximum duration (1 year)")
		int ok = timed_extban_rewrite("$t:31536000:*!*@*", now, buf, sizeof buf);
		CHECK(ok == 1);
		char expected2[256];
		snprintf(expected2, sizeof expected2, "$t:%lu:*!*@*", (unsigned long)(now + 31536000));
		CHECK(strcmp(buf, expected2) == 0);
	END_SECTION

	SECTION("§1  rewrite: absolute timestamp → not rewritten (no double-rewrite)")
		/* An access entry already in absolute form must not be re-rewritten
		 * when re-submitted.  now = 2025-01-01; ts = 2025-01-01 + 5min < 1 year
		 * but this value (1735689900) is >> 31536000 so it won't be treated as
		 * a duration. */
		int ok = timed_extban_rewrite("$t:1735689900:nick!*@*", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: duration exceeds 1 year → rejected")
		int ok = timed_extban_rewrite("$t:31536001:*!*@*", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: zero duration → rejected")
		int ok = timed_extban_rewrite("$t:0:*!*@*", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: missing colon after duration → rejected")
		int ok = timed_extban_rewrite("$t:300 nick!*@*", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: non-timed extban → no rewrite")
		int ok = timed_extban_rewrite("$a:foo", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: plain hostmask → no rewrite")
		int ok = timed_extban_rewrite("nick!*@*", now, buf, sizeof buf);
		CHECK(ok == 0);
	END_SECTION

	SECTION("§1  rewrite: inner mask preserved verbatim")
		int ok = timed_extban_rewrite("$t:60:*!baduser@*.example.com", now, buf, sizeof buf);
		CHECK(ok == 1);
		const char *colon2 = strchr(buf + 3, ':');
		CHECK(colon2 != NULL);
		CHECK(strcmp(colon2 + 1, "*!baduser@*.example.com") == 0);
	END_SECTION

	/* -----------------------------------------------------------------
	 * §2  expire_at parse
	 * -------------------------------------------------------------- */
	SECTION("§2  parse: well-formed absolute banstr")
		time_t ts = parse_expire_at("$t:1735689900:nick!*@*");
		CHECK(ts == (time_t)1735689900);
	END_SECTION

	SECTION("§2  parse: zero timestamp → 0 (invalid)")
		time_t ts = parse_expire_at("$t:0:nick!*@*");
		CHECK(ts == 0);
	END_SECTION

	SECTION("§2  parse: missing inner mask → 0")
		time_t ts = parse_expire_at("$t:1735689900");
		CHECK(ts == 0);   /* no colon after timestamp */
	END_SECTION

	SECTION("§2  parse: non-timed extban → 0")
		time_t ts = parse_expire_at("$a:foo");
		CHECK(ts == 0);
	END_SECTION

	SECTION("§2  parse: plain mask → 0")
		time_t ts = parse_expire_at("nick!*@*");
		CHECK(ts == 0);
	END_SECTION

	SECTION("§2  parse: case-insensitive $T:...")
		time_t ts = parse_expire_at("$T:1735689900:*!*@*");
		CHECK(ts == (time_t)1735689900);
	END_SECTION

	/* -----------------------------------------------------------------
	 * §3  Expiry check (eb_timed semantics)
	 * -------------------------------------------------------------- */
	SECTION("§3  active ban: expire_at in the future → MATCH")
		/* data = "ABS_TS:inner", where ABS_TS = now + 3600 */
		char data[64];
		snprintf(data, sizeof data, "%lu:nick!*@*", (unsigned long)(now + 3600));
		int r = timed_extban_check(data, now);
		CHECK(r == EB_MATCH);
	END_SECTION

	SECTION("§3  exactly at expiry boundary → NOMATCH (expired)")
		char data[64];
		snprintf(data, sizeof data, "%lu:nick!*@*", (unsigned long)now);
		int r = timed_extban_check(data, now);
		CHECK(r == EB_NOMATCH);
	END_SECTION

	SECTION("§3  expired ban: expire_at in the past → NOMATCH")
		char data[64];
		snprintf(data, sizeof data, "%lu:nick!*@*", (unsigned long)(now - 1));
		int r = timed_extban_check(data, now);
		CHECK(r == EB_NOMATCH);
	END_SECTION

	SECTION("§3  NULL data → INVALID")
		int r = timed_extban_check(NULL, now);
		CHECK(r == EB_INVALID);
	END_SECTION

	SECTION("§3  empty timestamp → INVALID")
		int r = timed_extban_check(":nick!*@*", now);
		CHECK(r == EB_INVALID);
	END_SECTION

	SECTION("§3  zero timestamp → INVALID")
		int r = timed_extban_check("0:nick!*@*", now);
		CHECK(r == EB_INVALID);
	END_SECTION

	SECTION("§3  no colon → INVALID")
		int r = timed_extban_check("9999999999", now);
		CHECK(r == EB_INVALID);
	END_SECTION

	SECTION("§3  empty inner mask → INVALID")
		char data[64];
		snprintf(data, sizeof data, "%lu:", (unsigned long)(now + 3600));
		int r = timed_extban_check(data, now);
		CHECK(r == EB_INVALID);
	END_SECTION

	SECTION("§3  inner mask present and active → MATCH")
		char data[64];
		snprintf(data, sizeof data, "%lu:$a:spammer", (unsigned long)(now + 300));
		int r = timed_extban_check(data, now);
		CHECK(r == EB_MATCH);
	END_SECTION

	/* -----------------------------------------------------------------
	 * §4  Access-list reaper parse logic
	 *
	 * Replicates the expire_channel_bans() access_list sweep:
	 *   - skip non-$t: masks
	 *   - skip masks with invalid/zero timestamps
	 *   - reap (return 1) if now >= expire_at
	 *   - keep (return 0) if now < expire_at
	 * -------------------------------------------------------------- */
	SECTION("§4  reaper: plain hostmask → keep")
		CHECK(access_mask_should_reap("nick!*@*", now) == 0);
	END_SECTION

	SECTION("§4  reaper: non-timed extban → keep")
		CHECK(access_mask_should_reap("$a:foo", now) == 0);
	END_SECTION

	SECTION("§4  reaper: active $t: mask → keep")
		char am[64];
		snprintf(am, sizeof am, "$t:%lu:nick!*@*", (unsigned long)(now + 3600));
		CHECK(access_mask_should_reap(am, now) == 0);
	END_SECTION

	SECTION("§4  reaper: expired $t: mask → reap")
		char am[64];
		snprintf(am, sizeof am, "$t:%lu:nick!*@*", (unsigned long)(now - 1));
		CHECK(access_mask_should_reap(am, now) == 1);
	END_SECTION

	SECTION("§4  reaper: exactly at expiry boundary → reap")
		char am[64];
		snprintf(am, sizeof am, "$t:%lu:nick!*@*", (unsigned long)now);
		CHECK(access_mask_should_reap(am, now) == 1);
	END_SECTION

	SECTION("§4  reaper: zero timestamp → keep (invalid)")
		CHECK(access_mask_should_reap("$t:0:nick!*@*", now) == 0);
	END_SECTION

	SECTION("§4  reaper: missing inner mask → keep (invalid format)")
		/* "$t:1735689900" has no second colon so *ep != ':' → skipped */
		CHECK(access_mask_should_reap("$t:1735689900", now) == 0);
	END_SECTION

	SECTION("§4  reaper: case-insensitive $T: prefix → reap when expired")
		char am[64];
		snprintf(am, sizeof am, "$T:%lu:*!*@*", (unsigned long)(now - 60));
		CHECK(access_mask_should_reap(am, now) == 1);
	END_SECTION

	SECTION("§4  reaper: nested extban inner mask → reap when expired")
		char am[64];
		snprintf(am, sizeof am, "$t:%lu:$a:spammer", (unsigned long)(now - 1));
		CHECK(access_mask_should_reap(am, now) == 1);
	END_SECTION

	/* -----------------------------------------------------------------
	 * Summary
	 * -------------------------------------------------------------- */
	printf("\n%s  (%d failure%s)\n",
	       _failures == 0 ? "ALL PASS" : "FAILED",
	       _failures, _failures == 1 ? "" : "s");

	return _failures == 0 ? 0 : 1;
}
