/*
 * test_bucket_hot.c — standalone unit test for the three privilege hot arrays.
 *
 * Tests the core insert/remove/swap-delete logic introduced when the linked-
 * list buckets (send_ops, send_voice, send_can_talk) were replaced with flat
 * contiguous arrays (ops_hot, voice_hot, talk_hot).
 *
 * Compile:  gcc -std=c11 -Wall -Wextra -o test_bucket_hot test_bucket_hot.c
 * Run:      ./test_bucket_hot
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <stdbool.h>

/* -------------------------------------------------------------------------
 * Minimal stub types mirroring include/channel.h
 * ---------------------------------------------------------------------- */

typedef struct Client   { int id; } Client;
typedef struct Channel  Channel;
typedef struct membership membership;

typedef struct {
	Client     *client_p;
	membership *msptr;
} membership_hot_t;

/* Bucket PMASK bits */
#define PMASK_IN_ALL   0x01u
#define PMASK_IN_OPS   0x02u
#define PMASK_IN_VOICE 0x04u
#define PMASK_IN_TALK  0x08u

struct Channel {
	membership_hot_t *ops_hot;   uint32_t ops_count,   ops_cap;
	membership_hot_t *voice_hot; uint32_t voice_count, voice_cap;
	membership_hot_t *talk_hot;  uint32_t talk_count,  talk_cap;
};

struct membership {
	Channel   *chptr;
	Client    *client_p;
	unsigned   flags;
	uint32_t   ops_idx;
	uint32_t   voice_idx;
	uint32_t   talk_idx;
	uint32_t   sendmask;
};

/* -------------------------------------------------------------------------
 * Hot-array helpers (verbatim from ircd/channel.c)
 * ---------------------------------------------------------------------- */

static void
ops_hot_insert(Channel *chptr, membership *m)
{
	if(chptr->ops_count >= chptr->ops_cap) {
		uint32_t new_cap = chptr->ops_cap ? chptr->ops_cap * 2 : 8;
		chptr->ops_hot = realloc(chptr->ops_hot, new_cap * sizeof(membership_hot_t));
		chptr->ops_cap = new_cap;
	}
	m->ops_idx = chptr->ops_count;
	chptr->ops_hot[chptr->ops_count++] = (membership_hot_t){ m->client_p, m };
}

static void
ops_hot_remove(Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->ops_count;
	if(idx < last) {
		chptr->ops_hot[idx] = chptr->ops_hot[last];
		chptr->ops_hot[idx].msptr->ops_idx = idx;
	}
}

static void
voice_hot_insert(Channel *chptr, membership *m)
{
	if(chptr->voice_count >= chptr->voice_cap) {
		uint32_t new_cap = chptr->voice_cap ? chptr->voice_cap * 2 : 8;
		chptr->voice_hot = realloc(chptr->voice_hot, new_cap * sizeof(membership_hot_t));
		chptr->voice_cap = new_cap;
	}
	m->voice_idx = chptr->voice_count;
	chptr->voice_hot[chptr->voice_count++] = (membership_hot_t){ m->client_p, m };
}

static void
voice_hot_remove(Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->voice_count;
	if(idx < last) {
		chptr->voice_hot[idx] = chptr->voice_hot[last];
		chptr->voice_hot[idx].msptr->voice_idx = idx;
	}
}

static void
talk_hot_insert(Channel *chptr, membership *m)
{
	if(chptr->talk_count >= chptr->talk_cap) {
		uint32_t new_cap = chptr->talk_cap ? chptr->talk_cap * 2 : 8;
		chptr->talk_hot = realloc(chptr->talk_hot, new_cap * sizeof(membership_hot_t));
		chptr->talk_cap = new_cap;
	}
	m->talk_idx = chptr->talk_count;
	chptr->talk_hot[chptr->talk_count++] = (membership_hot_t){ m->client_p, m };
}

static void
talk_hot_remove(Channel *chptr, uint32_t idx)
{
	uint32_t last = --chptr->talk_count;
	if(idx < last) {
		chptr->talk_hot[idx] = chptr->talk_hot[last];
		chptr->talk_hot[idx].msptr->talk_idx = idx;
	}
}

/* Simplified recompute: ops/voice/talk with no MODE_MODERATED */
static void
recompute(membership *m, bool moderated)
{
	/* Remove from all arrays first */
	Channel *ch = m->chptr;
	if(m->sendmask & PMASK_IN_OPS)   ops_hot_remove(ch, m->ops_idx);
	if(m->sendmask & PMASK_IN_VOICE) voice_hot_remove(ch, m->voice_idx);
	if(m->sendmask & PMASK_IN_TALK)  talk_hot_remove(ch, m->talk_idx);
	m->sendmask = 0;
	m->ops_idx = m->voice_idx = m->talk_idx = UINT32_MAX;

#define CHFL_CHANOP 0x0002u
#define CHFL_OWNER  0x0004u
#define CHFL_VOICE  0x0001u

	if(m->flags & (CHFL_CHANOP | CHFL_OWNER)) {
		m->sendmask |= PMASK_IN_OPS | PMASK_IN_VOICE;
		ops_hot_insert(ch, m);
		voice_hot_insert(ch, m);
	} else if(m->flags & CHFL_VOICE) {
		m->sendmask |= PMASK_IN_VOICE;
		voice_hot_insert(ch, m);
	}

	if(!moderated || (m->flags & (CHFL_CHANOP | CHFL_OWNER | CHFL_VOICE))) {
		m->sendmask |= PMASK_IN_TALK;
		talk_hot_insert(ch, m);
	}
}

/* -------------------------------------------------------------------------
 * Test helpers
 * ---------------------------------------------------------------------- */

static int passed = 0, failed = 0;

#define ASSERT(cond, msg)                                                \
	do {                                                             \
		if(!(cond)) {                                            \
			fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); \
			failed++;                                        \
		} else {                                                 \
			passed++;                                        \
		}                                                        \
	} while(0)

static membership *make_member(Channel *ch, Client *cl, unsigned flags)
{
	membership *m = calloc(1, sizeof *m);
	m->chptr    = ch;
	m->client_p = cl;
	m->flags    = flags;
	m->ops_idx = m->voice_idx = m->talk_idx = UINT32_MAX;
	return m;
}

static Channel *make_channel(void)
{
	return calloc(1, sizeof(Channel));
}

static Client *make_client(int id)
{
	Client *c = calloc(1, sizeof *c);
	c->id = id;
	return c;
}

/* Verify that arr[idx].msptr == m and m->*_idx == idx */
#define CHECK_IDX(arr, count, m, idx_field, label)                       \
	do {                                                             \
		uint32_t _i = (m)->idx_field;                            \
		ASSERT(_i != UINT32_MAX, label " idx is not UINT32_MAX");\
		ASSERT(_i < (count), label " idx in bounds");            \
		ASSERT((arr)[_i].msptr == (m), label " slot->msptr roundtrip"); \
		ASSERT((arr)[_i].client_p == (m)->client_p, label " slot->client_p"); \
	} while(0)

/* -------------------------------------------------------------------------
 * Tests
 * ---------------------------------------------------------------------- */

static void test_plain_member_no_moderated(void)
{
	puts("--- test_plain_member_no_moderated");
	Channel *ch = make_channel();
	Client  *cl = make_client(1);
	membership *m = make_member(ch, cl, 0 /* CHFL_PEON */);

	recompute(m, false);

	/* Plain member with no +m: in talk_hot, not in ops_hot/voice_hot */
	ASSERT(ch->ops_count   == 0, "no ops");
	ASSERT(ch->voice_count == 0, "no voice");
	ASSERT(ch->talk_count  == 1, "one talker");
	CHECK_IDX(ch->talk_hot, ch->talk_count, m, talk_idx, "talk");
	ASSERT(m->ops_idx   == UINT32_MAX, "ops_idx sentinel");
	ASSERT(m->voice_idx == UINT32_MAX, "voice_idx sentinel");

	free(m); free(cl); free(ch->talk_hot); free(ch);
}

static void test_chanop_member(void)
{
	puts("--- test_chanop_member");
	Channel *ch = make_channel();
	Client  *cl = make_client(2);
	membership *m = make_member(ch, cl, CHFL_CHANOP);

	recompute(m, false);

	ASSERT(ch->ops_count   == 1, "one op");
	ASSERT(ch->voice_count == 1, "op in voice_hot");
	ASSERT(ch->talk_count  == 1, "op in talk_hot");
	CHECK_IDX(ch->ops_hot,   ch->ops_count,   m, ops_idx,   "ops");
	CHECK_IDX(ch->voice_hot, ch->voice_count, m, voice_idx, "voice");
	CHECK_IDX(ch->talk_hot,  ch->talk_count,  m, talk_idx,  "talk");

	free(m); free(cl);
	free(ch->ops_hot); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_voiced_member(void)
{
	puts("--- test_voiced_member");
	Channel *ch = make_channel();
	Client  *cl = make_client(3);
	membership *m = make_member(ch, cl, CHFL_VOICE);

	recompute(m, false);

	ASSERT(ch->ops_count   == 0, "voiced not in ops_hot");
	ASSERT(ch->voice_count == 1, "voiced in voice_hot");
	ASSERT(ch->talk_count  == 1, "voiced in talk_hot");
	CHECK_IDX(ch->voice_hot, ch->voice_count, m, voice_idx, "voice");
	CHECK_IDX(ch->talk_hot,  ch->talk_count,  m, talk_idx,  "talk");
	ASSERT(m->ops_idx == UINT32_MAX, "ops_idx sentinel");

	free(m); free(cl);
	free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_moderated_blocks_plain(void)
{
	puts("--- test_moderated_blocks_plain");
	Channel *ch = make_channel();
	Client  *cl = make_client(4);
	membership *m = make_member(ch, cl, 0 /* plain */);

	recompute(m, true /* +m */);

	ASSERT(ch->ops_count   == 0, "no ops");
	ASSERT(ch->voice_count == 0, "no voice");
	ASSERT(ch->talk_count  == 0, "plain excluded from talk by +m");
	ASSERT(m->talk_idx == UINT32_MAX, "talk_idx sentinel");

	free(m); free(cl); free(ch);
}

static void test_moderated_voiced_can_talk(void)
{
	puts("--- test_moderated_voiced_can_talk");
	Channel *ch = make_channel();
	Client  *cl = make_client(5);
	membership *m = make_member(ch, cl, CHFL_VOICE);

	recompute(m, true /* +m */);

	ASSERT(ch->talk_count == 1, "voiced can talk under +m");
	CHECK_IDX(ch->talk_hot, ch->talk_count, m, talk_idx, "talk");

	free(m); free(cl); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_swap_delete_middle(void)
{
	puts("--- test_swap_delete_middle (3 ops, remove middle)");
	Channel *ch = make_channel();
	Client  *c0 = make_client(10);
	Client  *c1 = make_client(11);
	Client  *c2 = make_client(12);
	membership *m0 = make_member(ch, c0, CHFL_CHANOP);
	membership *m1 = make_member(ch, c1, CHFL_CHANOP);
	membership *m2 = make_member(ch, c2, CHFL_CHANOP);

	recompute(m0, false);
	recompute(m1, false);
	recompute(m2, false);

	ASSERT(ch->ops_count == 3, "3 ops initially");
	ASSERT(m0->ops_idx == 0, "m0 at slot 0");
	ASSERT(m1->ops_idx == 1, "m1 at slot 1");
	ASSERT(m2->ops_idx == 2, "m2 at slot 2");

	/* Remove m1 (middle) — m2 should swap into slot 1 */
	ops_hot_remove(ch, m1->ops_idx);
	m1->ops_idx = UINT32_MAX;

	ASSERT(ch->ops_count == 2, "2 ops after remove");
	/* m2 displaced to slot 1 */
	ASSERT(m2->ops_idx  == 1, "m2 displaced to slot 1");
	ASSERT(ch->ops_hot[0].msptr == m0, "slot 0 still m0");
	ASSERT(ch->ops_hot[1].msptr == m2, "slot 1 now m2");
	ASSERT(ch->ops_hot[0].client_p == c0, "slot 0 client_p ok");
	ASSERT(ch->ops_hot[1].client_p == c2, "slot 1 client_p ok");

	free(m0); free(m1); free(m2);
	free(c0); free(c1); free(c2);
	free(ch->ops_hot); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_swap_delete_last(void)
{
	puts("--- test_swap_delete_last (remove last, no swap needed)");
	Channel *ch = make_channel();
	Client  *c0 = make_client(20);
	Client  *c1 = make_client(21);
	membership *m0 = make_member(ch, c0, CHFL_CHANOP);
	membership *m1 = make_member(ch, c1, CHFL_CHANOP);

	recompute(m0, false);
	recompute(m1, false);

	ASSERT(ch->ops_count == 2, "2 ops");
	ASSERT(m1->ops_idx == 1, "m1 at slot 1");

	ops_hot_remove(ch, m1->ops_idx);
	m1->ops_idx = UINT32_MAX;

	ASSERT(ch->ops_count == 1, "1 op after last removed");
	ASSERT(m0->ops_idx   == 0, "m0 still at slot 0");
	ASSERT(ch->ops_hot[0].msptr == m0, "slot 0 still m0");

	free(m0); free(m1);
	free(c0); free(c1);
	free(ch->ops_hot); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_recompute_mode_flip(void)
{
	puts("--- test_recompute_mode_flip (+m then -m)");
	Channel *ch = make_channel();
	Client  *c0 = make_client(30);
	Client  *c1 = make_client(31);
	membership *m_op   = make_member(ch, c0, CHFL_CHANOP);
	membership *m_peon = make_member(ch, c1, 0);

	/* No +m: both in talk_hot */
	recompute(m_op,   false);
	recompute(m_peon, false);
	ASSERT(ch->talk_count == 2, "both in talk before +m");

	/* Simulate +m: recompute both */
	recompute(m_op,   true);
	recompute(m_peon, true);
	ASSERT(ch->talk_count == 1, "only op in talk under +m");
	ASSERT(ch->talk_hot[0].msptr == m_op, "op is the talker");
	ASSERT(m_peon->talk_idx == UINT32_MAX, "peon excluded");

	/* Simulate -m: recompute both */
	recompute(m_op,   false);
	recompute(m_peon, false);
	ASSERT(ch->talk_count == 2, "both back in talk after -m");
	/* Both must have valid indices */
	ASSERT(m_op->talk_idx   != UINT32_MAX, "op has talk_idx");
	ASSERT(m_peon->talk_idx != UINT32_MAX, "peon has talk_idx");
	CHECK_IDX(ch->talk_hot, ch->talk_count, m_op,   talk_idx, "op talk");
	CHECK_IDX(ch->talk_hot, ch->talk_count, m_peon, talk_idx, "peon talk");

	free(m_op); free(m_peon);
	free(c0); free(c1);
	free(ch->ops_hot); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

static void test_many_members_array_growth(void)
{
	puts("--- test_many_members_array_growth (200 ops)");
	const int N = 200;
	Channel    *ch      = make_channel();
	Client    **clients = calloc(N, sizeof *clients);
	membership **mems   = calloc(N, sizeof *mems);

	for(int i = 0; i < N; i++) {
		clients[i] = make_client(i);
		mems[i]    = make_member(ch, clients[i], CHFL_CHANOP);
		recompute(mems[i], false);
	}

	ASSERT(ch->ops_count == (uint32_t)N,   "200 in ops_hot");
	ASSERT(ch->voice_count == (uint32_t)N, "200 in voice_hot");
	ASSERT(ch->talk_count == (uint32_t)N,  "200 in talk_hot");

	/* Verify every member's idx is correct */
	bool ok = true;
	for(int i = 0; i < N; i++) {
		if(ch->ops_hot[mems[i]->ops_idx].msptr != mems[i]) ok = false;
		if(ch->voice_hot[mems[i]->voice_idx].msptr != mems[i]) ok = false;
		if(ch->talk_hot[mems[i]->talk_idx].msptr != mems[i]) ok = false;
	}
	ASSERT(ok, "all 200 idx roundtrips correct");

	/* Remove every other member and verify invariants */
	for(int i = 0; i < N; i += 2) {
		if(mems[i]->sendmask & PMASK_IN_OPS)   ops_hot_remove(ch,   mems[i]->ops_idx);
		if(mems[i]->sendmask & PMASK_IN_VOICE) voice_hot_remove(ch, mems[i]->voice_idx);
		if(mems[i]->sendmask & PMASK_IN_TALK)  talk_hot_remove(ch,  mems[i]->talk_idx);
		mems[i]->sendmask = 0;
	}

	uint32_t expected = N / 2;
	ASSERT(ch->ops_count   == expected, "100 remain in ops_hot after mass remove");
	ASSERT(ch->voice_count == expected, "100 remain in voice_hot");
	ASSERT(ch->talk_count  == expected, "100 remain in talk_hot");

	/* Verify remaining members' roundtrips */
	ok = true;
	for(int i = 0; i < N; i++) {
		if(!(mems[i]->sendmask & PMASK_IN_OPS)) continue;
		if(ch->ops_hot[mems[i]->ops_idx].msptr != mems[i]) ok = false;
	}
	ASSERT(ok, "remaining 100 idx roundtrips still correct");

	for(int i = 0; i < N; i++) {
		free(mems[i]);
		free(clients[i]);
	}
	free(mems); free(clients);
	free(ch->ops_hot); free(ch->voice_hot); free(ch->talk_hot); free(ch);
}

int main(void)
{
	test_plain_member_no_moderated();
	test_chanop_member();
	test_voiced_member();
	test_moderated_blocks_plain();
	test_moderated_voiced_can_talk();
	test_swap_delete_middle();
	test_swap_delete_last();
	test_recompute_mode_flip();
	test_many_members_array_growth();

	printf("\n%d passed, %d failed\n", passed, failed);
	return failed ? 1 : 0;
}
