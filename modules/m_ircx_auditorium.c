/*
 * modules/m_ircx_auditorium.c
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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

/*
 * IRCX Auditorium mode (+x)
 *
 * When enabled on a channel, normal (non-op) members cannot see each
 * other.  JOIN/PART notifications for non-ops are suppressed for other
 * non-ops, and NAMES only shows operators to regular members.
 *
 * On mode set (+x): fake PART messages are sent from every local non-op
 * member to every other local non-op member, so clients immediately see
 * hidden users "leave" the channel.
 *
 * On mode unset (-x): fake JOIN messages are sent in the reverse direction
 * so regular members become visible to each other again.
 *
 * The mode flag is dynamically allocated via cflag_add('x') so the core
 * channel functions use chmode_flags['x'] to detect auditorium channels.
 * When the module is not loaded, chmode_flags['x'] == 0 and no auditorium
 * filtering occurs.
 *
 * Note: +u is reserved for IRCX NOKNOCK mode per draft-pfenning-irc-extensions-04.
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "modules.h"
#include "chmode.h"
#include "send.h"

static const char ircx_auditorium_desc[] =
	"Provides IRCX auditorium channel mode (+x) that hides non-ops from each other";

static unsigned int MODE_AUDITORIUM;

/*
 * chm_auditorium - mode handler for +x (auditorium).
 *
 * Delegates the standard bookkeeping (permission check, mode_limit_simple,
 * mc_push, bit flip) to chm_simple(), then — if the mode actually changed —
 * sends fake PART or JOIN bursts so local non-op members immediately see
 * the auditorium effect on their client.
 */
static void
chm_auditorium(struct Client *source_p, struct Channel *chptr,
               int alevel, int parc, int *parn,
               const char **parv, int *errors, int dir, char c, long mode_type)
{
	/* Snapshot mode state before chm_simple() may change it. */
	bool was_set = (chptr->mode.mode & mode_type) != 0;

	/* Let chm_simple handle allow_mode_change, mode_limit_simple,
	 * mc_push, and the actual bit flip. */
	chm_simple(source_p, chptr, alevel, parc, parn, parv, errors, dir, c, mode_type);

	/* Did the mode actually change? */
	bool is_set = (chptr->mode.mode & mode_type) != 0;
	if (was_set == is_set)
		return;

	const uint32_t n = chptr->local_count;

	if (is_set) {
		/*
		 * +x just set: each local non-op becomes hidden from every
		 * other local non-op.  Send a fake PART from each hidden member
		 * to each recipient so they see those users "leave".
		 */
		for (uint32_t i = 0; i < n; i++) {
			struct membership *mi = chptr->local_hot[i].msptr;
			struct Client     *ci = chptr->local_hot[i].client_p;

			if (is_chanop_voiced(mi))
				continue;	/* elevated — stays visible */

			/* Fake-part ci from the view of every other local non-op. */
			for (uint32_t j = 0; j < n; j++) {
				if (i == j)
					continue;

				struct membership *mj = chptr->local_hot[j].msptr;
				struct Client     *cj = chptr->local_hot[j].client_p;

				if (is_chanop_voiced(mj))
					continue;	/* elevated — already sees all */
				if (IsIOError(cj))
					continue;

				sendto_one(cj, ":%s!%s@%s PART %s",
				           ci->name, ci->username, ci->host,
				           chptr->chname);
			}
		}
	} else {
		/*
		 * -x just unset: non-op members become visible again.
		 * Send a fake JOIN from each non-op to every other non-op.
		 */
		for (uint32_t i = 0; i < n; i++) {
			struct membership *mi = chptr->local_hot[i].msptr;
			struct Client     *ci = chptr->local_hot[i].client_p;

			if (is_chanop_voiced(mi))
				continue;	/* elevated — always visible */

			/* Fake-join ci into the view of every other local non-op. */
			for (uint32_t j = 0; j < n; j++) {
				if (i == j)
					continue;

				struct membership *mj = chptr->local_hot[j].msptr;
				struct Client     *cj = chptr->local_hot[j].client_p;

				if (is_chanop_voiced(mj))
					continue;	/* elevated — already sees all */
				if (IsIOError(cj))
					continue;

				sendto_one(cj, ":%s!%s@%s JOIN %s",
				           ci->name, ci->username, ci->host,
				           chptr->chname);
			}
		}
	}
}

static int
modinit(void)
{
	MODE_AUDITORIUM = cflag_add('x', chm_auditorium);
	if (MODE_AUDITORIUM == 0)
		return -1;

	return 0;
}

static void
moddeinit(void)
{
	cflag_orphan('x');
}

DECLARE_MODULE_AV2(ircx_auditorium, modinit, moddeinit, NULL, NULL, NULL, NULL, NULL, ircx_auditorium_desc);
