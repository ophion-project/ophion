/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_modex.c: IRCX MODEX command for extended channel/member mode listing and setting.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

/*
 * IRCX MODEX command per draft-pfenning-irc-extensions-04.
 *
 * MODEX <target> [+|-<MODENAME> ...]
 *
 * Without mode arguments, lists the extended (named) modes currently active
 * on the target channel or channel member.  With mode arguments, sets or
 * unsets the named modes; the changes are applied via the core channel mode
 * engine and propagated as ordinary MODE messages.
 *
 * Target forms:
 *   #channel        - channel binary modes
 *   #channel,nick   - member status modes for the named nick
 *
 * Replies:
 *   806 RPL_MODEXLIST  <target> :<mode list>   (active modes, space-separated)
 *   807 RPL_MODEXEND   <target> :End of modes
 *
 * Channel modes (IRCX name -> IRC2 letter):
 *   PUBLIC          (special: absence of any visibility flag)
 *   PRIVATE  +p     SECRET     +s   HIDDEN    +h   (visibility; mutually exclusive)
 *   MODERATED +m    TOPICOP    +t   INVITEONLY +i   NOEXTERN +n
 *   KNOCK +u        AUTHONLY   +a   NOFORMAT   +f   CLONEABLE +d
 *   AUDITORIUM +x   NOWHISPER  +w
 *   REGISTERED +r (oper-only)   SERVICE +z (oper-only)   CLONE +E (oper-only)
 *
 * Member modes (for channel,nick targets):
 *   OWNER +q   HOST +o   VOICE +v
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "chmode.h"
#include "hash.h"
#include "match.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "parse.h"
#include "s_serv.h"
#include "send.h"

static const char ircx_modex_desc[] =
	"Provides IRCX MODEX command for extended channel/member mode listing and setting";

static void m_modex(struct MsgBuf *msgbuf_p, struct Client *client_p,
		    struct Client *source_p, int parc, const char *parv[]);

struct Message modex_msgtab = {
	"MODEX", 0, 0, 0, 0,
	{mg_unreg, {m_modex, 2}, mg_ignore, mg_ignore, mg_ignore, {m_modex, 2}}
};

mapi_clist_av1 ircx_modex_clist[] = { &modex_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_modex, NULL, NULL, ircx_modex_clist,
		   NULL, NULL, NULL, NULL, ircx_modex_desc);

/* -------------------------------------------------------------------------
 * Channel-mode name table
 * ---------------------------------------------------------------------- */

struct modex_chan_entry {
	const char  *name;
	char         letter;      /* '\0' for PUBLIC (no direct IRC2 letter) */
	unsigned int static_bit;  /* fixed MODE_* bit; 0 means look up chmode_flags[] */
	int          server_only; /* non-zero: requires oper privileges to change */
};

static const struct modex_chan_entry modex_chan_table[] = {
	/* PUBLIC is the absence of all visibility flags -- handled specially */
	{ "PUBLIC",     '\0', 0,               0 },
	/* Visibility group (mutually exclusive) */
	{ "PRIVATE",    'p',  MODE_PRIVATE,    0 },
	{ "HIDDEN",     'h',  0,               0 },  /* dynamic: m_ircx_modes */
	{ "SECRET",     's',  MODE_SECRET,     0 },
	/* Standard binary modes */
	{ "MODERATED",  'm',  MODE_MODERATED,  0 },
	{ "TOPICOP",    't',  MODE_TOPICLIMIT, 0 },
	{ "INVITEONLY", 'i',  MODE_INVITEONLY, 0 },
	{ "NOEXTERN",   'n',  MODE_NOPRIVMSGS, 0 },
	/* IRCX extension modes */
	{ "KNOCK",      'u',  0,               0 },  /* dynamic: m_ircx_modes */
	{ "AUTHONLY",   'a',  0,               0 },  /* dynamic: m_ircx_modes */
	{ "NOFORMAT",   'f',  0,               0 },  /* dynamic: m_ircx_modes */
	{ "CLONEABLE",  'd',  0,               0 },  /* dynamic: m_ircx_modes */
	{ "AUDITORIUM", 'x',  0,               0 },  /* dynamic: m_ircx_auditorium */
	{ "NOWHISPER",  'w',  0,               0 },  /* dynamic: m_ircx_whisper */
	/* Oper-only modes */
	{ "REGISTERED", 'r',  0,               1 },  /* dynamic: m_ircx_modes, oper-only */
	{ "SERVICE",    'z',  0,               1 },  /* dynamic: m_ircx_modes, oper-only */
	{ "CLONE",      'E',  0,               1 },  /* dynamic: m_ircx_modes, oper-only */
	{ NULL, '\0', 0, 0 }
};

/* -------------------------------------------------------------------------
 * Member-mode name table
 * ---------------------------------------------------------------------- */

struct modex_memb_entry {
	const char  *name;
	char         letter;
	unsigned int chfl;
};

static const struct modex_memb_entry modex_memb_table[] = {
	{ "OWNER", 'q', CHFL_OWNER  },
	{ "HOST",  'o', CHFL_CHANOP },
	{ "VOICE", 'v', CHFL_VOICE  },
	{ NULL, '\0', 0 }
};

/* -------------------------------------------------------------------------
 * Helper: return the mode bitmask for a channel-mode table entry.
 * Returns 0 if the mode is not currently loaded.
 * ---------------------------------------------------------------------- */
static unsigned int
get_chan_bit(const struct modex_chan_entry *entry)
{
	if (entry->static_bit)
		return entry->static_bit;
	if (entry->letter != '\0')
		return (unsigned int)chmode_flags[(unsigned char)entry->letter];
	return 0;
}

/* -------------------------------------------------------------------------
 * List operations -- query path
 * ---------------------------------------------------------------------- */

/*
 * modex_list_channel - send RPL_MODEXLIST/RPL_MODEXEND for a channel.
 *
 * Builds a space-separated string of all currently active IRCX mode names
 * and sends it in a single 806 reply followed by 807.
 */
static void
modex_list_channel(struct Client *source_p, struct Channel *chptr)
{
	char buf[512];
	unsigned int hidden_bit = (unsigned int)chmode_flags[(unsigned char)'h'];
	int is_vis = (chptr->mode.mode & (MODE_PRIVATE | MODE_SECRET)) != 0
	             || (hidden_bit && (chptr->mode.mode & hidden_bit) != 0);
	int first = 1;

	buf[0] = '\0';

	/* PUBLIC = no visibility flags set */
	if (!is_vis) {
		op_strlcpy(buf, "PUBLIC", sizeof buf);
		first = 0;
	}

	for (int i = 0; modex_chan_table[i].name != NULL; i++) {
		const struct modex_chan_entry *entry = &modex_chan_table[i];

		if (entry->letter == '\0')
			continue;   /* skip the PUBLIC sentinel */

		unsigned int bit = get_chan_bit(entry);
		if (!bit)
			continue;   /* mode not loaded by any module */

		if (!(chptr->mode.mode & bit))
			continue;   /* mode not set on this channel */

		if (!first)
			op_strlcat(buf, " ", sizeof buf);
		op_strlcat(buf, entry->name, sizeof buf);
		first = 0;
	}

	/* Fallback: always emit at least PUBLIC */
	if (first)
		op_strlcpy(buf, "PUBLIC", sizeof buf);

	sendto_one_numeric(source_p, RPL_MODEXLIST,
			   form_str(RPL_MODEXLIST), chptr->chname, buf);
	sendto_one_numeric(source_p, RPL_MODEXEND,
			   form_str(RPL_MODEXEND), chptr->chname);
}

/*
 * modex_list_member - send RPL_MODEXLIST/RPL_MODEXEND for a channel member.
 *
 * full_target is the "channel,nick" string used in the reply.
 */
static void
modex_list_member(struct Client *source_p, const char *full_target,
		  struct membership *msptr)
{
	char buf[256];
	int  first = 1;

	buf[0] = '\0';

	for (int i = 0; modex_memb_table[i].name != NULL; i++) {
		if (!(msptr->flags & modex_memb_table[i].chfl))
			continue;

		if (!first)
			op_strlcat(buf, " ", sizeof buf);
		op_strlcat(buf, modex_memb_table[i].name, sizeof buf);
		first = 0;
	}

	/* Empty list is valid (plain member with no status flags) */
	sendto_one_numeric(source_p, RPL_MODEXLIST,
			   form_str(RPL_MODEXLIST), full_target, buf);
	sendto_one_numeric(source_p, RPL_MODEXEND,
			   form_str(RPL_MODEXEND), full_target);
}

/* -------------------------------------------------------------------------
 * Set operations -- mode-change path
 * ---------------------------------------------------------------------- */

/*
 * modex_set_channel - parse IRCX named modes and apply them to a channel.
 *
 * modestr contains space-separated tokens like "+MODERATED -TOPICOP +AUTHONLY".
 * Each name is translated to its IRC2 letter and the resulting compact mode
 * string is handed to set_channel_mode(), which handles permission checks,
 * mutual-exclusivity enforcement, and network propagation.
 *
 * +PUBLIC is special: it removes all currently-set visibility flags so the
 * channel becomes publicly visible.
 */
static void
modex_set_channel(struct Client *source_p, struct Channel *chptr,
		  const char *modestr)
{
	char modebuf[MODEBUFLEN];
	char workbuf[512];
	const char *mode_parv[2];
	char *save;
	int mlen   = 0;
	int pub_add = 0;

	op_strlcpy(workbuf, modestr, sizeof workbuf);

	for (char *tok = op_strtok_r(workbuf, " ", &save);
	     tok != NULL;
	     tok = op_strtok_r(NULL, " ", &save))
	{
		int add;
		const char *name;

		if      (*tok == '+') { add = 1; name = tok + 1; }
		else if (*tok == '-') { add = 0; name = tok + 1; }
		else continue;

		if (*name == '\0')
			continue;

		if (irccmp(name, "PUBLIC") == 0) {
			if (add)
				pub_add = 1;
			continue;
		}

		for (int i = 0; modex_chan_table[i].name != NULL; i++) {
			const struct modex_chan_entry *entry = &modex_chan_table[i];

			if (entry->letter == '\0')
				continue;
			if (irccmp(name, entry->name) != 0)
				continue;

			if (mlen + 2 < (int)sizeof(modebuf)) {
				modebuf[mlen++] = add ? '+' : '-';
				modebuf[mlen++] = entry->letter;
			}
			break;
		}
	}

	/*
	 * +PUBLIC: remove any currently-set visibility mode so the channel
	 * returns to the default PUBLIC state.  We only emit the -letter if
	 * the mode is actually set, to avoid spurious mode-change broadcasts.
	 */
	if (pub_add) {
		unsigned int hidden_bit =
			(unsigned int)chmode_flags[(unsigned char)'h'];

		if ((chptr->mode.mode & MODE_PRIVATE)
		    && mlen + 2 < (int)sizeof(modebuf)) {
			modebuf[mlen++] = '-';
			modebuf[mlen++] = 'p';
		}
		if ((chptr->mode.mode & MODE_SECRET)
		    && mlen + 2 < (int)sizeof(modebuf)) {
			modebuf[mlen++] = '-';
			modebuf[mlen++] = 's';
		}
		if (hidden_bit && (chptr->mode.mode & hidden_bit)
		    && mlen + 2 < (int)sizeof(modebuf)) {
			modebuf[mlen++] = '-';
			modebuf[mlen++] = 'h';
		}
	}

	if (mlen == 0)
		return;

	modebuf[mlen] = '\0';
	mode_parv[0] = modebuf;
	/* Pass the source's actual channel membership so permission checks
	 * (e.g. CHFL_OWNER for +q-gated modes) work correctly for channel
	 * creators and other elevated members.
	 */
	set_channel_mode(source_p, source_p, chptr,
			 find_channel_membership(chptr, source_p), 1, mode_parv);
}

/*
 * modex_set_member - parse IRCX named member modes and apply them.
 *
 * modestr contains space-separated tokens like "+HOST -VOICE".
 * Each name is translated to its IRC2 letter and a mode string plus the
 * nick parameter(s) are passed to set_channel_mode().
 */
static void
modex_set_member(struct Client *source_p, struct Channel *chptr,
		 const char *nick, const char *modestr)
{
	char modebuf[MODEBUFLEN];
	char workbuf[512];
	const char *mode_parv[MAXMODEPARAMS + 1];
	char *save;
	int mlen    = 0;
	int nparams = 0;

	op_strlcpy(workbuf, modestr, sizeof workbuf);

	for (char *tok = op_strtok_r(workbuf, " ", &save);
	     tok != NULL && nparams < MAXMODEPARAMS;
	     tok = op_strtok_r(NULL, " ", &save))
	{
		int add;
		const char *name;

		if      (*tok == '+') { add = 1; name = tok + 1; }
		else if (*tok == '-') { add = 0; name = tok + 1; }
		else continue;

		if (*name == '\0')
			continue;

		for (int i = 0; modex_memb_table[i].name != NULL; i++) {
			if (irccmp(name, modex_memb_table[i].name) != 0)
				continue;

			if (mlen + 2 < (int)sizeof(modebuf)) {
				modebuf[mlen++] = add ? '+' : '-';
				modebuf[mlen++] = modex_memb_table[i].letter;
				mode_parv[1 + nparams] = nick;
				nparams++;
			}
			break;
		}
	}

	if (mlen == 0)
		return;

	modebuf[mlen] = '\0';
	mode_parv[0] = modebuf;
	/* Pass the source's actual channel membership so permission checks
	 * reflect the caller's real channel status (e.g. CHFL_OWNER).
	 */
	set_channel_mode(source_p, source_p, chptr,
			 find_channel_membership(chptr, source_p),
			 1 + nparams, mode_parv);
}

/* -------------------------------------------------------------------------
 * Command handler
 * ---------------------------------------------------------------------- */

/*
 * m_modex - MODEX command handler
 *
 *   MODEX <target> [+|-MODENAME ...]
 *
 * <target> is either a channel name or "channel,nick".
 */
static void
m_modex(struct MsgBuf *msgbuf_p, struct Client *client_p,
	struct Client *source_p, int parc, const char *parv[])
{
	char chan_buf[LOC_CHANNELLEN + 1];
	char full_target[LOC_CHANNELLEN + OPERNICKLEN + 2]; /* "#channel,nick\0" */
	struct membership *msptr = NULL;
	const char *nick_part = NULL;

	if (parc < 2 || EmptyString(parv[1])) {
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			   me.name,
			   EmptyString(source_p->name) ? "*" : source_p->name,
			   "MODEX");
		return;
	}

	const char *target = parv[1];

	/* Check for "channel,nick" form */
	const char *comma = strchr(target, ',');
	if (comma != NULL) {
		size_t chanlen = (size_t)(comma - target);

		if (chanlen >= sizeof(chan_buf))
			chanlen = sizeof(chan_buf) - 1;
		memcpy(chan_buf, target, chanlen);
		chan_buf[chanlen] = '\0';
		nick_part = comma + 1;
		target = chan_buf;

		/* Build full target string for numeric replies */
		op_strlcpy(full_target, chan_buf, sizeof full_target);
		op_strlcat(full_target, ",", sizeof full_target);
		op_strlcat(full_target, nick_part, sizeof full_target);
	} else {
		op_strlcpy(full_target, target, sizeof full_target);
	}

	/* Resolve the channel */
	struct Channel *chptr = find_channel(target);
	if (chptr == NULL) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				   form_str(ERR_NOSUCHCHANNEL), target);
		return;
	}

	/* If "channel,nick": resolve and validate the member */
	if (nick_part != NULL) {
		struct Client *target_p = find_named_client(nick_part);

		if (target_p == NULL) {
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
					   form_str(ERR_NOSUCHNICK), nick_part);
			return;
		}
		msptr = find_channel_membership(chptr, target_p);
		if (msptr == NULL) {
			sendto_one_numeric(source_p, ERR_USERNOTINCHANNEL,
					   form_str(ERR_USERNOTINCHANNEL),
					   nick_part, chptr->chname);
			return;
		}
	}

	if (parc > 2 && !EmptyString(parv[2])) {
		/* Mode-setting path */
		if (msptr != NULL)
			modex_set_member(source_p, chptr, nick_part, parv[2]);
		else
			modex_set_channel(source_p, chptr, parv[2]);
	} else {
		/* Query path */
		if (msptr != NULL)
			modex_list_member(source_p, full_target, msptr);
		else
			modex_list_channel(source_p, chptr);
	}
}
