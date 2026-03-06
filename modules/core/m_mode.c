/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_mode.c: Sets a user or channel mode.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 *
 *  $Id: m_mode.c 1006 2006-03-09 15:32:14Z nenolod $
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_user.h"
#include "s_conf.h"
#include "s_serv.h"
#include "logger.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "packet.h"
#include "s_newconf.h"

static const char mode_desc[] =
	"Provides the MODE and MLOCK client and server commands, and TS6 server-to-server TMODE and BMASK commands";

static void m_mode(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mu_mode_isircx(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_mode(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_tmode(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_mlock(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_bmask(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message mode_msgtab = {
	"MODE", 0, 0, 0, 0,
	{{mu_mode_isircx, 0}, {m_mode, 2}, {m_mode, 3}, {ms_mode, 3}, mg_ignore, {m_mode, 2}}
};
struct Message tmode_msgtab = {
	"TMODE", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_tmode, 4}, {ms_tmode, 4}, mg_ignore, mg_ignore}
};
struct Message mlock_msgtab = {
	"MLOCK", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_mlock, 3}, {ms_mlock, 3}, mg_ignore, mg_ignore}
};
struct Message bmask_msgtab = {
	"BMASK", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, {ms_bmask, 5}, mg_ignore, mg_ignore}
};

mapi_clist_av1 mode_clist[] = {
	&mode_msgtab, &tmode_msgtab, &mlock_msgtab, &bmask_msgtab, NULL
};

DECLARE_MODULE_AV2(mode, NULL, NULL, mode_clist, NULL, NULL, NULL, NULL, mode_desc);

/*
 * mu_mode_isircx - handle MODE before registration.
 *
 * Per IRCX draft-pfenning-irc-extensions-04, pre-registration clients may
 * probe IRCX support via "MODE nick ISIRCX".  Respond with RPL_IRCX to
 * confirm support; reject all other pre-registration MODE usage.
 */
static void __attribute__((cold))
mu_mode_isircx(struct MsgBuf *msgbuf_p, struct Client *client_p,
               struct Client *source_p, int parc, const char *parv[])
{
	/* Accept both "MODE ISIRCX" and "MODE nick ISIRCX". */
	if (parc >= 2 && (!irccmp(parv[1], "ISIRCX") ||
	                  (parc >= 3 && !irccmp(parv[2], "ISIRCX")))) {
		sendto_one_numeric(client_p, RPL_IRCX, form_str(RPL_IRCX));
		return;
	}
	sendto_one(client_p, form_str(ERR_NOTREGISTERED), me.name);
}

/*
 * m_mode - MODE command handler (client and oper-sourced).
 *      parv[1] = channel or nick
 *      parv[2..] = mode string + parameters
 */
static void __attribute__((hot))
m_mode(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
       struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *dest = parv[1];
	int operspy = 0;

	/* Operspy: "MODE !#channel" reveals all ban/mode info. */
	if (IsOperSpy(source_p) && *dest == '!') {
		dest++;
		operspy = 1;
		if (__builtin_expect(EmptyString(dest), 0)) {
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			           me.name, source_p->name, "MODE");
			return;
		}
	}

	/* Non-channel targets are user modes. */
	if (!IsChanPrefix(*dest)) {
		user_mode(client_p, source_p, parc, parv);
		return;
	}

	if (__builtin_expect(!check_channel_name(dest), 0)) {
		sendto_one_numeric(source_p, ERR_BADCHANNAME,
		                   form_str(ERR_BADCHANNAME), parv[1]);
		return;
	}

	struct Channel *const chptr = find_channel(dest);
	if (__builtin_expect(chptr == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), parv[1]);
		return;
	}

	/* No mode parameters — send the current mode string. */
	if (parc < 3) {
		if (operspy)
			report_operspy(source_p, "MODE", chptr->chname);

		sendto_one(source_p, form_str(RPL_CHANNELMODEIS),
		           me.name, source_p->name, parv[1],
		           operspy ? channel_modes(chptr, &me)
		                   : channel_modes(chptr, source_p));

		sendto_one(source_p, form_str(RPL_CREATIONTIME),
		           me.name, source_p->name, parv[1], chptr->channelts);
		return;
	}

	/* End the flood grace period, except for bare ban/quiet list queries. */
	if (MyClient(source_p) && !IsFloodDone(source_p)) {
		const bool is_list_query =
			(parc == 3) &&
			(parv[2][0] == 'b' || parv[2][0] == 'q') &&
			(parv[2][1] == '\0');
		if (!is_list_query)
			flood_endgrace(source_p);
	}

	struct membership *const msptr =
		find_channel_membership(chptr, source_p);
	set_channel_mode(client_p, source_p, chptr, msptr, parc - 2, parv + 2);
}

static void __attribute__((hot))
ms_mode(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
        struct Client *restrict source_p, int parc, const char *parv[])
{
	struct Channel *const chptr = find_channel(parv[1]);
	if (__builtin_expect(chptr == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), parv[1]);
		return;
	}
	set_channel_mode(client_p, source_p, chptr, NULL, parc - 2, parv + 2);
}

static void __attribute__((hot))
ms_tmode(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
         struct Client *restrict source_p, int parc, const char *parv[])
{
	if (__builtin_expect(!IsChanPrefix(parv[2][0]) ||
	                     !check_channel_name(parv[2]), 0)) {
		sendto_one_numeric(source_p, ERR_BADCHANNAME,
		                   form_str(ERR_BADCHANNAME), parv[2]);
		return;
	}

	struct Channel *const chptr = find_channel(parv[2]);
	if (__builtin_expect(chptr == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), parv[2]);
		return;
	}

	/* Drop the TMODE if its TS is newer than ours. */
	if (atol(parv[1]) > chptr->channelts)
		return;

	if (IsServer(source_p)) {
		set_channel_mode(client_p, source_p, chptr, NULL,
		                 parc - 3, parv + 3);
	} else {
		struct membership *const msptr =
			find_channel_membership(chptr, source_p);
		set_channel_mode(client_p, source_p, chptr, msptr,
		                 parc - 3, parv + 3);
	}
}

static void
ms_mlock(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
         struct Client *restrict source_p, int parc, const char *parv[])
{
	if (__builtin_expect(!IsChanPrefix(parv[2][0]) ||
	                     !check_channel_name(parv[2]), 0)) {
		sendto_one_numeric(source_p, ERR_BADCHANNAME,
		                   form_str(ERR_BADCHANNAME), parv[2]);
		return;
	}

	struct Channel *const chptr = find_channel(parv[2]);
	if (__builtin_expect(chptr == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), parv[2]);
		return;
	}

	/* Drop the MLOCK if its TS is newer than ours. */
	if (atol(parv[1]) > chptr->channelts)
		return;

	if (IsServer(source_p))
		set_channel_mlock(client_p, source_p, chptr, parv[3], true);
}

/*
 * possibly_remove_lower_forward - remove an existing ban entry whose
 * forward target sorts lower than the one we are about to add, so the
 * higher-priority forward wins on netburst.
 */
static void
possibly_remove_lower_forward(struct Client *restrict fakesource_p, int mems,
                              struct Channel *restrict chptr,
                              op_dlink_list *restrict banlist, int mchar,
                              const char *restrict mask,
                              const char *restrict forward)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, banlist->head) {
		struct Ban *const actualBan = ptr->data;
		if (!irccmp(actualBan->banstr, mask) &&
		    (actualBan->forward == NULL ||
		     irccmp(actualBan->forward, forward) < 0)) {
			sendto_channel_local(fakesource_p, mems, chptr,
			    ":%s MODE %s -%c %s%s%s",
			    fakesource_p->name, chptr->chname, mchar,
			    actualBan->banstr,
			    actualBan->forward ? "$" : "",
			    actualBan->forward ? actualBan->forward : "");
			op_dlinkDelete(&actualBan->node, banlist);
			free_ban(actualBan);
			return;
		}
	}
}

static void __attribute__((hot))
ms_bmask(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
         struct Client *restrict source_p, int parc, const char *parv[])
{
	if (__builtin_expect(!IsChanPrefix(parv[2][0]) ||
	                     !check_channel_name(parv[2]), 0))
		return;

	struct Channel *const chptr = find_channel(parv[2]);
	if (__builtin_expect(chptr == NULL, 0))
		return;

	/* Drop BMASK if its TS is newer than ours. */
	if (atol(parv[1]) > chptr->channelts)
		return;

	op_dlink_list *banlist;
	long mode_type;
	int needcap;
	int mems;

	switch (parv[3][0]) {
	case 'b':
		banlist   = &chptr->banlist;
		mode_type = CHFL_BAN;
		needcap   = NOCAPS;
		mems      = ALL_MEMBERS;
		break;
	case 'e':
		banlist   = &chptr->exceptlist;
		mode_type = CHFL_EXCEPTION;
		needcap   = CAP_EX;
		mems      = ONLY_CHANOPS;
		break;
	case 'I':
		banlist   = &chptr->invexlist;
		mode_type = CHFL_INVEX;
		needcap   = CAP_IE;
		mems      = ONLY_CHANOPS;
		break;
	default:
		return;
	}

	const int mchar = parv[3][0];

	/*
	 * During netburst, hide the originating server name from local
	 * clients when flatten_links is active and EOB has not been sent.
	 */
	struct Client *const fakesource_p =
		(ConfigServerHide.flatten_links && !HasSentEob(source_p))
		? &me : source_p;

	static char modebuf[BUFSIZE];
	static char parabuf[BUFSIZE];

	const int mlen = snprintf(modebuf, BUFSIZE, ":%s MODE %s +",
	                          fakesource_p->name, chptr->chname);
	if(mlen < 0 || mlen >= BUFSIZE)
		return;
	char *mbuf = modebuf + mlen;
	parabuf[0] = '\0';

	int plen      = 0;
	int modecount = 0;

	char *s = LOCAL_COPY(parv[4]);

	/* Skip leading whitespace. */
	while (*s == ' ')
		s++;

	/* Split the space-separated ban list. */
	char *t = strchr(s, ' ');
	if (t != NULL) {
		*t++ = '\0';
		while (*t == ' ')
			t++;
	}

	while (!EmptyString(s)) {
		/* Leading ':' is a protocol error — skip this entry. */
		if (*s == ':')
			goto nextban;

		const int tlen = (int)strlen(s);

		/* Bail out on oversized entries to avoid buffer overrun. */
		if (__builtin_expect(tlen > MODEBUFLEN, 0))
			break;

		char *forward = strchr(s + 1, '$');
		if (forward != NULL) {
			*forward++ = '\0';
			if (*forward == '\0') {
				forward = NULL;
			} else {
				possibly_remove_lower_forward(
					fakesource_p, mems, chptr,
					banlist, mchar, s, forward);
			}
		}

		if (add_id(fakesource_p, chptr, s, forward, banlist, mode_type)) {
			/* Flush if the current batch is full. */
			if (mlen + MAXMODEPARAMS + plen + tlen > BUFSIZE - 5 ||
			    modecount >= MAXMODEPARAMS) {
				*mbuf = '\0';
				if (plen > 0) parabuf[plen - 1] = '\0'; /* strip trailing space */
				sendto_channel_local(fakesource_p, mems, chptr,
				                     "%s %s", modebuf, parabuf);
				mbuf        = modebuf + mlen;
				parabuf[0]  = '\0';
				plen        = 0;
				modecount   = 0;
			}

			/* Restore the '$' separator before transmitting. */
			if (forward != NULL)
				forward[-1] = '$';

			*mbuf++ = (char)mchar;
			int arglen = op_snprintf_append(parabuf, BUFSIZE, "%s ", s);
			/* op_snprintf_append returns total bytes in buffer (orig+appended).
			 * Assign, don't accumulate: plen += arglen would double-count
			 * the existing prefix on every iteration. */
			if(arglen <= 0 || arglen >= BUFSIZE)
				break;
			plen = arglen;
			modecount++;
		}

	nextban:
		s = t;
		if (s != NULL) {
			t = strchr(s, ' ');
			if (t != NULL) {
				*t++ = '\0';
				while (*t == ' ')
					t++;
			}
		}
	}

	if (modecount) {
		*mbuf = '\0';
		if (plen > 0) parabuf[plen - 1] = '\0'; /* strip trailing space */
		sendto_channel_local(fakesource_p, mems, chptr,
		                     "%s %s", modebuf, parabuf);
	}

	sendto_server(client_p, chptr, CAP_TS6 | needcap, NOCAPS,
	              ":%s BMASK %ld %s %s :%s",
	              source_p->id, (long)chptr->channelts,
	              chptr->chname, parv[3], parv[4]);
}
