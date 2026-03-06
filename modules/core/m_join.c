/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_join.c: Joins a channel.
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
 *  $Id: m_join.c 3131 2007-01-21 15:36:31Z jilles $
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "s_serv.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "packet.h"
#include "chmode.h"
#include "ratelimit.h"
#include "s_assert.h"
#include "hook.h"

static const char join_desc[] =
	"Provides the JOIN and TS6 SJOIN commands to facilitate joining and creating channels";

static void m_join(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_join(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_sjoin(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static int h_can_create_channel;
static int h_channel_join;
static int h_channel_lowerts;

struct Message join_msgtab = {
	"JOIN", 0, 0, 0, 0,
	{mg_unreg, {m_join, 2}, {ms_join, 2}, mg_ignore, mg_ignore, {m_join, 2}}
};

struct Message sjoin_msgtab = {
	"SJOIN", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, mg_ignore, {ms_sjoin, 4}, mg_ignore, mg_ignore}
};

mapi_clist_av1 join_clist[] = { &join_msgtab, &sjoin_msgtab, NULL };

mapi_hlist_av1 join_hlist[] = {
	{ "can_create_channel", &h_can_create_channel },
	{ "channel_join",       &h_channel_join       },
	{ "channel_lowerts",    &h_channel_lowerts    },
	{ NULL, NULL },
};

DECLARE_MODULE_AV2(join, NULL, NULL, join_clist, join_hlist, NULL, NULL, NULL, join_desc);

/* ---------------------------------------------------------------------------
 * Forward declarations
 * --------------------------------------------------------------------------- */

static void do_join_0(struct Client *client_p, struct Client *source_p);
static bool check_channel_name_loc(struct Client *source_p, const char *name);
static void send_join_error(struct Client *source_p, int numeric, const char *name);
static char *set_final_mode(char *mbuf, char *parabuf,
                             struct Mode *mode, struct Mode *oldmode);
static void remove_our_modes(struct Channel *chptr, struct Client *source_p);
static void remove_ban_list(struct Channel *chptr, struct Client *source_p,
                             op_dlink_list *list, char c, int mems);
static bool parse_sjoin_modes(struct Mode *mode, const char *modestr,
                               int parc, const char **parv, int *args_out);
static void append_membership_mode(char **mbuf_p, char *modebuf, const char **para,
                                   int *pargs, struct Client *source_p,
                                   struct Channel *chptr, char flag,
                                   const char *name);

/* ---------------------------------------------------------------------------
 * check_cloneable — IRCX CLONEABLE (+d) channel redirect
 *
 * When a +d channel is full, find or create the next numbered clone.
 * Clone channels are named <original>1, <original>2, etc. and get +E set.
 * Returns the clone channel if found/created, NULL if none is available.
 * --------------------------------------------------------------------------- */

static struct Channel * __attribute__((cold))
check_cloneable(struct Client *source_p, struct Channel *chptr, char *key)
{
	/* Only handle +d channels. */
	if(!chmode_flags['d'] || !(chptr->mode.mode & chmode_flags['d']))
		return NULL;

	char clone_name[CHANNELLEN + 8];

	for(int clone_num = 1; clone_num <= 99; clone_num++)
	{
		snprintf(clone_name, sizeof(clone_name), "%s%d",
		         chptr->chname, clone_num);

		struct Channel *clone = find_channel(clone_name);
		if(clone != NULL)
		{
			if(IsMember(source_p, clone))
				continue;

			const char *next = NULL;
			if(can_join(source_p, clone, key, &next) == 0)
				return clone;
			continue;
		}

		/* Clone does not exist — create it. */
		bool isnew = false;
		clone = get_or_create_channel(source_p, clone_name, &isnew);
		if(clone == NULL)
			return NULL;

		if(isnew && chmode_flags['E'])
			clone->mode.mode |= chmode_flags['E'];

		if(isnew && chptr->mode.limit > 0)
			clone->mode.limit = chptr->mode.limit;

		/* Notify parent channel members of the new clone. */
		if(isnew)
			sendto_channel_local(NULL, ALL_MEMBERS, chptr,
			                     ":%s CLONE %s %s",
			                     me.name, chptr->chname, clone_name);
		return clone;
	}

	return NULL;
}

/* ---------------------------------------------------------------------------
 * check_forward — find the first joinable channel following forward chains
 *
 * Sets *err to the reason the original channel was denied.  Returns the
 * channel the user should be placed in (may be the original), or NULL if
 * there is nowhere to forward to.
 * --------------------------------------------------------------------------- */

static struct Channel *
check_forward(struct Client *source_p, struct Channel *chptr,
              char *key, int *err)
{
	const char *next = NULL;

	if((*err = can_join(source_p, chptr, key, &next)) == 0)
		return chptr;

	/* IRCX CLONEABLE (+d): redirect to a numbered clone on ERR_CHANNELISFULL. */
	if(*err == ERR_CHANNELISFULL)
	{
		struct Channel *clone = check_cloneable(source_p, chptr, key);
		if(clone != NULL)
			return clone;
	}

	if(IsNoForward(source_p) || !ConfigChannel.use_forward)
		return NULL;

	for(int depth = 0; depth < 16; depth++)
	{
		if(next == NULL)
			return NULL;

		chptr = find_channel(next);
		if(chptr == NULL)
			return NULL;

		/*
		 * Already on the forward target: suppress the original error —
		 * it is not the user's fault they are already here.
		 */
		if(IsMember(source_p, chptr))
		{
			*err = ERR_USERONCHANNEL;
			return NULL;
		}

		if(hash_find_resv(chptr->chname))
			return NULL;

		if(chptr->mode.mode & MODE_DISFORWARD)
			return NULL;

		int i = can_join(source_p, chptr, key, &next);
		if(i == 0)
			return chptr;
	}

	return NULL;
}

/* ---------------------------------------------------------------------------
 * m_join — local or remote-server JOIN
 *   parv[1] = channel list (comma-separated, optional =key suffixes)
 *   parv[2] = key list (comma-separated, positional)
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_join(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	(void)msgbuf_p;

	/* Only fully-registered users have source_p->user set. */
	if (!IsPerson(source_p) || source_p->user == NULL)
		return;
	/* Cache into a local so GCC does not lose the non-NULL fact after
	 * opaque calls like call_hook() that may alias source_p. */
	struct User *const user = source_p->user;

	char jbuf[BUFSIZE];   /* filtered channel list */
	char kbuf[BUFSIZE];   /* inline key list (parallel to jbuf) */

	jbuf[0] = kbuf[0] = '\0';

	/*
	 * First pass: validate, filter, and build jbuf/kbuf.
	 *
	 * JOIN 0,#chan1,#chan2 semantics:
	 *   - The bare token "0" parts all currently-joined channels.
	 *   - Only the first "0" is honoured; any pre-zero channels already
	 *     added to jbuf/kbuf are discarded when "0" is encountered.
	 *   - Channels listed after "0" are joined as usual.
	 */
	bool join_zero_seen = false;
	char *p;
	char *chanlist = LOCAL_COPY(parv[1]);

	for(char *name = op_strtok_r(chanlist, ",", &p);
	    name != NULL;
	    name = op_strtok_r(NULL, ",", &p))
	{
		if(*name == '0' && name[1] == '\0')
		{
			if(!join_zero_seen)
			{
				join_zero_seen = true;
				jbuf[0] = kbuf[0] = '\0';
				op_strlcpy(jbuf, "0", sizeof(jbuf));
				op_strlcpy(kbuf, "*", sizeof(kbuf));
			}
			continue;
		}

		/* Inline key: #channel=key — strip suffix, keep key separately. */
		char *inline_key = strchr(name, '=');
		if(inline_key != NULL)
			*inline_key++ = '\0';

		if(!check_channel_name_loc(source_p, name) || strlen(name) > LOC_CHANNELLEN)
		{
			sendto_one_numeric(source_p, ERR_BADCHANNAME,
			                   form_str(ERR_BADCHANNAME),
			                   (unsigned char *)name);
			continue;
		}

		if(!IsChannelName(name))
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
			                   form_str(ERR_NOSUCHCHANNEL), name);
			continue;
		}

		struct ConfItem *aconf;
		if(!IsExemptResv(source_p) && (aconf = hash_find_resv(name)))
		{
			sendto_one_numeric(source_p, ERR_BADCHANNAME,
			                   form_str(ERR_BADCHANNAME), name);
			if(!IsExemptJupe(source_p) && !IsOper(source_p))
				sendto_realops_snomask(SNO_SPY, L_NETWIDE,
				                       "User %s (%s@%s) is attempting to join "
				                       "locally juped channel %s (%s)",
				                       source_p->name, source_p->username,
				                       source_p->orighost, name, aconf->passwd);
			else if(IsExemptJupe(source_p))
				aconf->port--;
			continue;
		}

		if(*jbuf)
			(void)op_strlcat(jbuf, ",", sizeof(jbuf));
		(void)op_strlcat(jbuf, name, sizeof(jbuf));

		if(*kbuf)
			(void)op_strlcat(kbuf, ",", sizeof(kbuf));
		(void)op_strlcat(kbuf, inline_key ? inline_key : "*", sizeof(kbuf));
	}

	/* Set up positional key iterator from parv[2]. */
	char *mykey = NULL;
	char *p2 = NULL;
	char *key = NULL;
	if(parc > 2)
	{
		mykey = LOCAL_COPY(parv[2]);
		key = op_strtok_r(mykey, ",", &p2);
	}

	/* Parallel inline-key iterator from kbuf. */
	char *p3 = NULL;
	char *ikey = op_strtok_r(kbuf, ",", &p3);

	for(char *name = op_strtok_r(jbuf, ",", &p);
	    name != NULL;
	    key  = key  ? op_strtok_r(NULL, ",", &p2) : NULL,
	    ikey = op_strtok_r(NULL, ",", &p3),
	    name = op_strtok_r(NULL, ",", &p))
	{
		/* Effective key: inline wins over positional; "*" means use positional. */
		const char *effective_key =
			(ikey && *ikey != '\0' && *ikey != '*') ? ikey : key;

		/* JOIN 0 — part all channels. */
		if(*name == '0' && !atoi(name))
		{
			if(user->channel.head == NULL)
				continue;
			do_join_0(&me, source_p);
			continue;
		}

		int flags = 0;
		/* Read channel count before call_hook; GCC retains user != NULL here. */
		const unsigned long chan_count = op_dlink_list_length(&user->channel);
		struct Channel *chptr = find_channel(name);

		if(chptr != NULL)
		{
			if(IsMember(source_p, chptr))
				continue;
		}
		else
		{
			hook_data_client_approval moduledata;
			moduledata.client   = source_p;
			moduledata.approved = 0;
			call_hook(h_can_create_channel, &moduledata);
			if(moduledata.approved != 0)
			{
				if(moduledata.approved != ERR_CUSTOM)
					send_join_error(source_p, moduledata.approved, name);
				continue;
			}
			flags = CHFL_OWNER;
		}
		if(chan_count >= (unsigned long)ConfigChannel.max_chans_per_user &&
		   (!IsExtendChans(source_p) ||
		    chan_count >= (unsigned long)ConfigChannel.max_chans_per_user_large))
		{
			sendto_one(source_p, form_str(ERR_TOOMANYCHANNELS),
			           me.name, source_p->name, name);
			continue;
		}

		if(chptr == NULL)
		{
			chptr = get_or_create_channel(source_p, name, NULL);
			if(chptr == NULL)
			{
				sendto_one(source_p, form_str(ERR_UNAVAILRESOURCE),
				           me.name, source_p->name, name);
				continue;
			}
		}

		int forward_err = 0;
		struct Channel *chptr2 = check_forward(source_p, chptr,
		                                       (char *)effective_key,
		                                       &forward_err);
		if(chptr2 == NULL)
		{
			if(forward_err != ERR_CUSTOM)
				send_join_error(source_p, forward_err, name);
			continue;
		}

		if(chptr != chptr2)
		{
			sendto_one_numeric(source_p, ERR_LINKCHANNEL,
			                   form_str(ERR_LINKCHANNEL),
			                   name, chptr2->chname);
			/* New clone channel: make the redirected user the founder. */
			if(op_dlink_list_length(&chptr2->members) == 0)
				flags = CHFL_OWNER;
		}

		chptr = chptr2;

		if(flags == 0 && !IsOperGeneral(source_p) && !IsExemptSpambot(source_p))
			check_spambot_warning(source_p, name);

		add_user_to_channel(chptr, source_p, flags);

		/* Throttle join counting. */
		if(chptr->mode.join_num &&
		   op_current_time() - chptr->join_delta >= chptr->mode.join_time)
		{
			chptr->join_count = 0;
			chptr->join_delta = op_current_time();
		}
		chptr->join_count++;

		credit_client_join(source_p);
		send_channel_join(chptr, source_p);

		/* New channel: apply auto modes and burst to servers. */
		if(flags & CHFL_OWNER)
		{
			chptr->channelts        = op_current_time();
			chptr->mode.mode       |= ConfigChannel.autochanmodes;
			const char *modes       = channel_modes(chptr, &me);

			sendto_channel_local(&me, ONLY_CHANOPS, chptr,
			                     ":%s MODE %s %s",
			                     me.name, chptr->chname, modes);
			sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
			              ":%s SJOIN %ld %s %s :@%s",
			              me.id, (long)chptr->channelts,
			              chptr->chname, modes, source_p->id);
		}
		else
		{
			sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
			              ":%s JOIN %ld %s +",
			              use_id(source_p), (long)chptr->channelts,
			              chptr->chname);
		}

		del_invite(chptr, source_p);

		if(chptr->topic != NULL)
		{
			sendto_one(source_p, form_str(RPL_TOPIC),
			           me.name, source_p->name,
			           chptr->chname, chptr->topic);
			sendto_one(source_p, form_str(RPL_TOPICWHOTIME),
			           me.name, source_p->name, chptr->chname,
			           chptr->topic_info,
			           (unsigned long)chptr->topic_time);
		}

		channel_member_names(chptr, source_p, 1);

		hook_data_channel_activity hook_info;
		hook_info.client = source_p;
		hook_info.chptr  = chptr;
		hook_info.key    = key;
		call_hook(h_channel_join, &hook_info);
	}
}

/* ---------------------------------------------------------------------------
 * ms_join — TS6 server-to-server JOIN
 *   parv[1] = channel TS
 *   parv[2] = channel name
 *   parv[3] = "+" (formerly modes, now ignored)
 *
 * A single "0" parameter parts all channels for the source client.
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
ms_join(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;

	/* JOIN 0 — part all channels. */
	if(parv[1][0] == '0' && parv[1][1] == '\0' && parc == 2)
	{
		do_join_0(client_p, source_p);
		return;
	}

	if(parc < 4)
		return;

	if(!IsChannelName(parv[2]) || !check_channel_name(parv[2]))
		return;

	/* Local channels cannot be joined by remote servers. */
	if(parv[2][0] == '&')
		return;

	struct Mode mode;
	mode.key[0] = mode.forward[0] = '\0';
	mode.mode = mode.limit = mode.join_num = mode.join_time = 0;

	bool isnew = false;
	struct Channel *chptr = get_or_create_channel(source_p, parv[2], &isnew);
	if(chptr == NULL)
		return;

	const time_t newts = atol(parv[1]);
	const time_t oldts = chptr->channelts;

	if(!isnew && !newts && oldts)
	{
		sendto_channel_local(&me, ALL_MEMBERS, chptr,
		                     ":%s NOTICE %s :*** Notice -- TS for %s changed from %ld to 0",
		                     me.name, chptr->chname, chptr->chname, (long)oldts);
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Server %s changing TS on %s from %ld to 0",
		                       source_p->name, chptr->chname, (long)oldts);
	}

	bool keep_our_modes = true;

	if(isnew)
		chptr->channelts = newts;
	else if(newts == 0 || oldts == 0)
		chptr->channelts = 0;
	else if(newts == oldts)
		; /* identical TS — no change */
	else if(newts < oldts)
	{
		keep_our_modes    = false;
		chptr->channelts  = newts;
	}

	if(!keep_our_modes)
	{
		char modebuf[MODEBUFLEN];
		char parabuf[MODEBUFLEN];
		char *mbuf = modebuf;

		mbuf = set_final_mode(mbuf, parabuf, &mode, &chptr->mode);
		chptr->mode = mode;
		remove_our_modes(chptr, source_p);

		op_dlink_node *ptr, *next_ptr;
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->invites.head)
			del_invite(chptr, ptr->data);

		chptr->join_count = chptr->join_delta = 0;

		sendto_channel_local(&me, ALL_MEMBERS, chptr,
		                     ":%s NOTICE %s :*** Notice -- TS for %s changed from %ld to %ld",
		                     me.name, chptr->chname, chptr->chname,
		                     (long)oldts, (long)newts);
		op_strlcpy(chptr->chname, parv[2], sizeof(chptr->chname));

		if(*modebuf != '\0')
			sendto_channel_local(source_p->servptr, ALL_MEMBERS, chptr,
			                     ":%s MODE %s %s %s",
			                     source_p->servptr->name,
			                     chptr->chname, modebuf, parabuf);

		set_channel_mlock(client_p, source_p, chptr, NULL, false);

		hook_data_channel hookdata;
		hookdata.client = source_p;
		hookdata.chptr  = chptr;
		call_hook(h_channel_lowerts, &hookdata);
	}

	if(!IsMember(source_p, chptr))
	{
		add_user_to_channel(chptr, source_p, CHFL_PEON);
		if(chptr->mode.join_num &&
		   op_current_time() - chptr->join_delta >= chptr->mode.join_time)
		{
			chptr->join_count = 0;
			chptr->join_delta = op_current_time();
		}
		chptr->join_count++;
		send_channel_join(chptr, source_p);
	}

	sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
	              ":%s JOIN %ld %s +",
	              source_p->id, (long)chptr->channelts, chptr->chname);
}

/* ---------------------------------------------------------------------------
 * parse_sjoin_modes — parse the mode-string and parameter slots from SJOIN
 * --------------------------------------------------------------------------- */

static bool
parse_sjoin_modes(struct Mode *mode, const char *modestr,
                  int parc, const char **parv, int *args_out)
{
	int args = 0;

	for(const char *s = modestr; *s; s++)
	{
		switch(*s)
		{
		case 'y':
			if(parc < 5 + args)
				return false;
			op_strlcpy(mode->forward, parv[4 + args], sizeof(mode->forward));
			args++;
			break;
		case 'j':
		{
			if(parc < 5 + args)
				return false;
			int joinc = 0, timeslice = 0;
			sscanf(parv[4 + args], "%d:%d", &joinc, &timeslice);
			mode->join_num  = joinc;
			mode->join_time = timeslice;
			args++;
			break;
		}
		case 'k':
			if(parc < 5 + args)
				return false;
			op_strlcpy(mode->key, parv[4 + args], sizeof(mode->key));
			args++;
			break;
		case 'l':
			if(parc < 5 + args)
				return false;
			mode->limit = atoi(parv[4 + args]);
			args++;
			break;
		default:
			if(chmode_flags[(int)*s] != 0)
				mode->mode |= chmode_flags[(int)*s];
			break;
		}
	}

	*args_out = args;
	return true;
}

/* ---------------------------------------------------------------------------
 * append_membership_mode — batch membership-mode letters and flush when full
 * --------------------------------------------------------------------------- */

static void
append_membership_mode(char **mbuf_p, char *modebuf, const char **para, int *pargs,
                        struct Client *source_p, struct Channel *chptr,
                        char flag, const char *name)
{
	*(*mbuf_p)++ = flag;
	para[(*pargs)++] = name;

	if(*pargs < MAXMODEPARAMS)
		return;

	**mbuf_p = '\0';
	sendto_channel_local(source_p, ALL_MEMBERS, chptr,
	                     ":%s MODE %s %s %s %s %s %s",
	                     source_p->name, chptr->chname, modebuf,
	                     para[0], para[1], para[2], para[3]);
	*mbuf_p    = modebuf;
	*(*mbuf_p)++ = '+';
	para[0] = para[1] = para[2] = para[3] = NULL;
	*pargs  = 0;
}

/* ---------------------------------------------------------------------------
 * ms_sjoin — TS6 server-to-server channel burst
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
ms_sjoin(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
         int parc, const char *parv[])
{
	(void)msgbuf_p;

	if(parc < 5)
		return;

	if(!IsChannelName(parv[2]) || !check_channel_name(parv[2]))
		return;

	if(*parv[2] == '&')
		return;

	char modebuf[MODEBUFLEN];
	char parabuf[MODEBUFLEN];
	char buf_uid[BUFSIZE];

	static const char empty_modes[] = "0";

	modebuf[0] = parabuf[0] = '\0';

	struct Mode mode;
	mode.key[0] = mode.forward[0] = '\0';
	mode.mode = mode.limit = mode.join_num = mode.join_time = 0;

	int pargs = 0;

	/* Hide connecting server during netburst. */
	struct Client *fakesource_p =
		(ConfigServerHide.flatten_links && !HasSentEob(source_p))
		? &me : source_p;

	const time_t newts = atol(parv[1]);

	int args = 0;
	if(!parse_sjoin_modes(&mode, parv[3], parc, parv, &args))
		return;

	/* Locate the start of the nick list, skipping leading spaces. */
	const char *s = parv[args + 4] ? parv[args + 4] : "";
	while(*s == ' ')
		s++;

	bool isnew = false;
	struct Channel *chptr = get_or_create_channel(source_p, parv[2], &isnew);
	if(chptr == NULL)
		return;

	const time_t   oldts   = chptr->channelts;
	struct Mode   *oldmode = &chptr->mode;

	if(!isnew && !newts && oldts)
	{
		sendto_channel_local(&me, ALL_MEMBERS, chptr,
		                     ":%s NOTICE %s :*** Notice -- TS for %s "
		                     "changed from %ld to 0",
		                     me.name, chptr->chname, chptr->chname, (long)oldts);
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Server %s changing TS on %s from %ld to 0",
		                       source_p->name, chptr->chname, (long)oldts);
	}

	bool keep_our_modes = true;
	bool keep_new_modes = true;

	if(isnew)
		chptr->channelts = newts;
	else if(newts == 0 || oldts == 0)
		chptr->channelts = 0;
	else if(newts == oldts)
		; /* identical TS */
	else if(newts < oldts)
	{
		keep_our_modes   = false;
		chptr->channelts = newts;
	}
	else
	{
		keep_new_modes = false;
	}

	if(!keep_new_modes)
	{
		mode = *oldmode;
	}
	else if(keep_our_modes)
	{
		mode.mode |= oldmode->mode;
		if(oldmode->limit > mode.limit)
			mode.limit = oldmode->limit;
		if(strcmp(mode.key, oldmode->key) < 0)
			op_strlcpy(mode.key, oldmode->key, sizeof(mode.key));
		if(oldmode->join_num > mode.join_num ||
		   (oldmode->join_num == mode.join_num &&
		    oldmode->join_time > mode.join_time))
		{
			mode.join_num  = oldmode->join_num;
			mode.join_time = oldmode->join_time;
		}
		if(irccmp(mode.forward, oldmode->forward) < 0)
			op_strlcpy(mode.forward, oldmode->forward, sizeof(mode.forward));
	}
	else
	{
		/* New modes win; clear join throttle if -j is being applied. */
		if(!mode.join_num)
			chptr->join_count = chptr->join_delta = 0;
	}

	char *mbuf = modebuf;
	mbuf = set_final_mode(mbuf, parabuf, &mode, oldmode);
	chptr->mode = mode;

	if(!keep_our_modes)
	{
		remove_our_modes(chptr, fakesource_p);

		op_dlink_node *ptr, *next_ptr;
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->invites.head)
			del_invite(chptr, ptr->data);

		if(op_dlink_list_length(&chptr->banlist) > 0)
			remove_ban_list(chptr, fakesource_p,
			                &chptr->banlist, 'b', ALL_MEMBERS);
		if(op_dlink_list_length(&chptr->exceptlist) > 0)
			remove_ban_list(chptr, fakesource_p,
			                &chptr->exceptlist, 'e', ONLY_CHANOPS);
		if(op_dlink_list_length(&chptr->invexlist) > 0)
			remove_ban_list(chptr, fakesource_p,
			                &chptr->invexlist, 'I', ONLY_CHANOPS);
		chptr->bants++;

		sendto_channel_local(&me, ALL_MEMBERS, chptr,
		                     ":%s NOTICE %s :*** Notice -- TS for %s changed from %ld to %ld",
		                     me.name, chptr->chname, chptr->chname,
		                     (long)oldts, (long)newts);
		op_strlcpy(chptr->chname, parv[2], sizeof(chptr->chname));
		set_channel_mlock(client_p, source_p, chptr, NULL, false);
	}

	if(*modebuf != '\0')
		sendto_channel_local(fakesource_p, ALL_MEMBERS, chptr,
		                     ":%s MODE %s %s %s",
		                     fakesource_p->name, chptr->chname,
		                     modebuf, parabuf);

	modebuf[0] = parabuf[0] = '\0';

	const char *modes = (parv[3][0] != '0' && keep_new_modes)
	                  ? channel_modes(chptr, source_p)
	                  : empty_modes;

	const int mlen_uid = snprintf(buf_uid, sizeof(buf_uid),
	                               ":%s SJOIN %ld %s %s :",
	                               use_id(source_p), (long)chptr->channelts,
	                               parv[2], modes);
	char *ptr_uid = buf_uid + mlen_uid;
	int   len_uid = 0;

	mbuf = modebuf;
	const char *para[MAXMODEPARAMS];
	para[0] = para[1] = para[2] = para[3] = "";
	pargs   = 0;

	*mbuf++ = '+';

	/* Tokenise the nick list in-place using space delimiters. */
	char *p = (char *)strchr(s, ' ');
	if(p != NULL)
		*p++ = '\0';

	int joins = 0;

	while(s != NULL)
	{
		int fl = 0;

		for(;;)
		{
			if(*s == '.')
			{ fl |= CHFL_OWNER;  s++; }
			else if(*s == '@')
			{ fl |= CHFL_CHANOP; s++; }
			else if(*s == '+')
			{ fl |= CHFL_VOICE;  s++; }
			else
				break;
		}

		struct Client *target_p = find_client(s);
		if(!target_p || target_p->from != client_p || !IsPerson(target_p))
			goto nextnick;

		/* Flush uid buffer if adding another status+nick+space would overflow. */
		if((mlen_uid + len_uid + IDLEN + 3) > (BUFSIZE - 3))
		{
			*(ptr_uid - 1) = '\0';
			sendto_server(client_p->from, NULL, CAP_TS6, NOCAPS,
			              "%s", buf_uid);
			ptr_uid = buf_uid + mlen_uid;
			len_uid = 0;
		}

		if(keep_new_modes)
		{
			if(fl & CHFL_OWNER)  { *ptr_uid++ = '.'; len_uid++; }
			if(fl & CHFL_CHANOP) { *ptr_uid++ = '@'; len_uid++; }
			if(fl & CHFL_VOICE)  { *ptr_uid++ = '+'; len_uid++; }
		}

		const int len = snprintf(ptr_uid, (size_t)(buf_uid + BUFSIZE - ptr_uid),
		                          "%s ", use_id(target_p));
		if (len <= 0)
			goto nextnick;
		ptr_uid += len;
		len_uid += len;

		if(!keep_new_modes)
			fl = 0;

		if(!IsMember(target_p, chptr))
		{
			add_user_to_channel(chptr, target_p, fl);
			send_channel_join(chptr, target_p);
			joins++;
		}

		if(fl & CHFL_OWNER)
			append_membership_mode(&mbuf, modebuf, para, &pargs,
			                       fakesource_p, chptr, 'q', target_p->name);
		if(fl & CHFL_CHANOP)
			append_membership_mode(&mbuf, modebuf, para, &pargs,
			                       fakesource_p, chptr, 'o', target_p->name);
		if(fl & CHFL_VOICE)
			append_membership_mode(&mbuf, modebuf, para, &pargs,
			                       fakesource_p, chptr, 'v', target_p->name);

nextnick:
		s = p;
		if(s && *s == '\0')
			s = p = NULL;
		if(s && (p = (char *)strchr(s, ' ')) != NULL)
			*p++ = '\0';
	}

	*mbuf = '\0';
	if(pargs)
	{
		sendto_channel_local(fakesource_p, ALL_MEMBERS, chptr,
		                     ":%s MODE %s %s %s %s %s %s",
		                     fakesource_p->name, chptr->chname, modebuf,
		                     para[0], CheckEmpty(para[1]),
		                     CheckEmpty(para[2]), CheckEmpty(para[3]));
	}

	if(!joins && !(chptr->mode.mode & MODE_PERMANENT) && isnew)
	{
		destroy_channel(chptr);
		return;
	}

	if(joins)
		*(ptr_uid - 1) = '\0';

	sendto_server(client_p->from, NULL, CAP_TS6, NOCAPS, "%s", buf_uid);
}

/* ---------------------------------------------------------------------------
 * do_join_0 — part all channels (legacy "JOIN 0")
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
do_join_0(struct Client *client_p, struct Client *source_p)
{
	if(MyClient(source_p) && !IsFloodDone(source_p))
		flood_endgrace(source_p);

	sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
	              ":%s JOIN 0", use_id(source_p));

	op_dlink_node *ptr;
	while((ptr = source_p->user->channel.head) != NULL)
	{
		if(MyConnect(source_p) &&
		   !IsOperGeneral(source_p) && !IsExemptSpambot(source_p))
			check_spambot_warning(source_p, NULL);

		struct membership *msptr = ptr->data;
		struct Channel    *chptr = msptr->chptr;

		sendto_channel_local(source_p, ALL_MEMBERS, chptr,
		                     ":%s!%s@%s PART %s",
		                     source_p->name, source_p->username,
		                     source_p->host, chptr->chname);
		remove_user_from_channel(msptr);
	}
}

/* ---------------------------------------------------------------------------
 * check_channel_name_loc — validate a channel name from a local client
 * --------------------------------------------------------------------------- */

static bool
check_channel_name_loc(struct Client *source_p, const char *name)
{
	s_assert(name != NULL);
	if(EmptyString(name))
		return false;

	if(ConfigFileEntry.disable_fake_channels && !IsOperGeneral(source_p))
	{
		for(const char *p = name; *p; p++)
		{
			if(!IsChanChar(*p) || IsFakeChanChar(*p))
				return false;
		}
	}
	else
	{
		for(const char *p = name; *p; p++)
		{
			if(!IsChanChar(*p))
				return false;
		}
	}

	if(ConfigChannel.only_ascii_channels)
	{
		for(const char *p = name; *p; p++)
		{
			if(*p < 33 || *p > 126)
				return false;
		}
	}

	return true;
}

/* ---------------------------------------------------------------------------
 * send_join_error — dispatch the appropriate join-failure numeric
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
send_join_error(struct Client *source_p, int numeric, const char *name)
{
	switch(numeric)
	{
#define NORMAL_NUMERIC(i) \
		case i: \
			sendto_one(source_p, form_str(i), \
			           me.name, source_p->name, name); \
			break

		NORMAL_NUMERIC(ERR_BANNEDFROMCHAN);
		NORMAL_NUMERIC(ERR_INVITEONLYCHAN);
		NORMAL_NUMERIC(ERR_BADCHANNELKEY);
		NORMAL_NUMERIC(ERR_CHANNELISFULL);
		NORMAL_NUMERIC(ERR_NEEDREGGEDNICK);
		NORMAL_NUMERIC(ERR_THROTTLE);
#undef NORMAL_NUMERIC

		default:
			sendto_one_numeric(source_p, numeric,
			                   "%s :Cannot join channel", name);
			break;
	}
}

/* ---------------------------------------------------------------------------
 * set_final_mode — compute the mode delta between old and new and emit it
 * --------------------------------------------------------------------------- */

/* Emit a direction prefix character only when the direction changes. */
#define SETDIR(new_dir, ch) \
	do { if(dir != (new_dir)) { *mbuf++ = (ch); dir = (new_dir); } } while(0)

static char *
set_final_mode(char *mbuf, char *parabuf, struct Mode *mode, struct Mode *oldmode)
{
	int   dir  = MODE_QUERY;
	char *pbuf = parabuf;

	/* Add flag modes not currently set. */
	for(int i = 0; i < 256; i++)
	{
		if((mode->mode & chmode_flags[i]) && !(oldmode->mode & chmode_flags[i]))
		{
			SETDIR(MODE_ADD, '+');
			*mbuf++ = (char)i;
		}
	}

	/* Remove flag modes that are no longer set. */
	for(int i = 0; i < 256; i++)
	{
		if((oldmode->mode & chmode_flags[i]) && !(mode->mode & chmode_flags[i]))
		{
			SETDIR(MODE_DEL, '-');
			*mbuf++ = (char)i;
		}
	}

	if(oldmode->limit && !mode->limit)
	{
		SETDIR(MODE_DEL, '-');
		*mbuf++ = 'l';
	}
	if(oldmode->key[0] && !mode->key[0])
	{
		SETDIR(MODE_DEL, '-');
		*mbuf++ = 'k';
		pbuf += snprintf(pbuf, parabuf + MODEBUFLEN - pbuf, "%s ", oldmode->key);
	}
	if(oldmode->join_num && !mode->join_num)
	{
		SETDIR(MODE_DEL, '-');
		*mbuf++ = 'j';
	}
	if(oldmode->forward[0] && !mode->forward[0])
	{
		SETDIR(MODE_DEL, '-');
		*mbuf++ = 'f';
	}
	if(mode->limit && oldmode->limit != mode->limit)
	{
		SETDIR(MODE_ADD, '+');
		*mbuf++ = 'l';
		pbuf += snprintf(pbuf, parabuf + MODEBUFLEN - pbuf, "%d ", mode->limit);
	}
	if(mode->key[0] && strcmp(oldmode->key, mode->key) != 0)
	{
		SETDIR(MODE_ADD, '+');
		*mbuf++ = 'k';
		pbuf += snprintf(pbuf, parabuf + MODEBUFLEN - pbuf, "%s ", mode->key);
	}
	if(mode->join_num &&
	   (oldmode->join_num != mode->join_num || oldmode->join_time != mode->join_time))
	{
		SETDIR(MODE_ADD, '+');
		*mbuf++ = 'j';
		pbuf += snprintf(pbuf, parabuf + MODEBUFLEN - pbuf,
		                  "%d:%d ", mode->join_num, mode->join_time);
	}
	if(mode->forward[0] && strcmp(oldmode->forward, mode->forward) != 0 &&
	   ConfigChannel.use_forward)
	{
		SETDIR(MODE_ADD, '+');
		*mbuf++ = 'y';
		pbuf += snprintf(pbuf, parabuf + MODEBUFLEN - pbuf, "%s ", mode->forward);
	}

	*mbuf = '\0';
	(void)pbuf;
	return mbuf;
}

#undef SETDIR

/* ---------------------------------------------------------------------------
 * Mode strip table for remove_our_modes
 * --------------------------------------------------------------------------- */

static const struct {
	unsigned int flag;
	char         letter;
} mode_strip_table[] = {
	{ CHFL_OWNER,  'q' },
	{ CHFL_CHANOP, 'o' },
	{ CHFL_VOICE,  'v' },
};

/* ---------------------------------------------------------------------------
 * remove_our_modes — strip all membership privilege flags on TS loss
 * --------------------------------------------------------------------------- */

static void
remove_our_modes(struct Channel *chptr, struct Client *source_p)
{
	char        lmodebuf[MODEBUFLEN];
	const char *lpara[MAXMODEPARAMS];
	int         count = 0;
	char       *mbuf  = lmodebuf;

	*mbuf++ = '-';
	for(int i = 0; i < MAXMODEPARAMS; i++)
		lpara[i] = NULL;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, chptr->members.head)
	{
		struct membership *msptr = ptr->data;

		for(int i = 0;
		    i < (int)(sizeof(mode_strip_table) / sizeof(*mode_strip_table));
		    i++)
		{
			if(!(msptr->flags & mode_strip_table[i].flag))
				continue;

			msptr->flags  &= ~mode_strip_table[i].flag;
			lpara[count++]  = msptr->client_p->name;
			*mbuf++         = mode_strip_table[i].letter;

			if(count < MAXMODEPARAMS)
				continue;

			/* Batch is full — flush it. */
			*mbuf = '\0';
			sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			                     ":%s MODE %s %s %s %s %s %s",
			                     source_p->name, chptr->chname, lmodebuf,
			                     lpara[0], lpara[1], lpara[2], lpara[3]);
			mbuf    = lmodebuf;
			*mbuf++ = '-';
			count   = 0;
			for(int j = 0; j < MAXMODEPARAMS; j++)
				lpara[j] = NULL;
		}
	}

	if(count != 0)
	{
		*mbuf = '\0';
		sendto_channel_local(source_p, ALL_MEMBERS, chptr,
		                     ":%s MODE %s %s %s %s %s %s",
		                     source_p->name, chptr->chname, lmodebuf,
		                     lpara[0] ? lpara[0] : "",
		                     lpara[1] ? lpara[1] : "",
		                     lpara[2] ? lpara[2] : "",
		                     lpara[3] ? lpara[3] : "");
	}
}

/* ---------------------------------------------------------------------------
 * remove_ban_list — clear an entire ban/except/invex list on TS loss
 * --------------------------------------------------------------------------- */

static void
remove_ban_list(struct Channel *chptr, struct Client *source_p,
                op_dlink_list *list, char c, int mems)
{
	char  lmodebuf[BUFSIZE];
	char  lparabuf[BUFSIZE];
	char *pbuf  = lparabuf;

	const int mlen = snprintf(lmodebuf, sizeof(lmodebuf),
	                           ":%s MODE %s -",
	                           source_p->name, chptr->chname);
	char *mbuf   = lmodebuf + mlen;
	int   count  = 0;
	int   cur_len = mlen;

	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, list->head)
	{
		struct Ban *banptr = ptr->data;

		const int plen = (int)strlen(banptr->banstr) +
		                 (banptr->forward ? (int)strlen(banptr->forward) + 1 : 0) + 2;

		if(count >= MAXMODEPARAMS || (cur_len + plen) > BUFSIZE - 4)
		{
			*mbuf     = '\0';
			*(pbuf - 1) = '\0';
			sendto_channel_local(source_p, mems, chptr,
			                     "%s %s", lmodebuf, lparabuf);
			cur_len = mlen;
			mbuf    = lmodebuf + mlen;
			pbuf    = lparabuf;
			count   = 0;
		}

		*mbuf++ = c;
		cur_len += plen;
		if(banptr->forward)
			pbuf += snprintf(pbuf, lparabuf + BUFSIZE - pbuf,
			                  "%s$%s ", banptr->banstr, banptr->forward);
		else
			pbuf += snprintf(pbuf, lparabuf + BUFSIZE - pbuf,
			                  "%s ", banptr->banstr);
		count++;

		free_ban(banptr);
	}

	*mbuf     = '\0';
	*(pbuf - 1) = '\0';
	sendto_channel_local(source_p, mems, chptr, "%s %s", lmodebuf, lparabuf);

	list->head = list->tail = NULL;
	list->length            = 0;
}
