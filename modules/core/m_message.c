/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_message.c: Sends a (PRIVMSG|NOTICE) message to a user or channel.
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
 *  $Id: m_message.c 1761 2006-07-27 19:27:49Z jilles $
 */

#include "stdinc.h"
#include "client.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "channel.h"
#include "match.h"
#include "hash.h"
#include "class.h"
#include "packet.h"
#include "send.h"
#include "s_newconf.h"
#include "s_stats.h"
#include "tgchange.h"
#include "inline/stringops.h"
#include "propertyset.h"
#include "chmode.h"

static const char message_desc[] =
	"Provides the PRIVMSG and NOTICE commands to send messages to users and channels";

static void m_message(enum message_type, struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void m_privmsg(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void m_notice(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static void expire_tgchange(void *unused);
static struct ev_entry *expire_tgchange_event;

static int
modinit(void)
{
	expire_tgchange_event = op_event_addish("expire_tgchange", expire_tgchange, NULL, 300);
	expire_tgchange(NULL);
	return 0;
}

static void
moddeinit(void)
{
	op_event_delete(expire_tgchange_event);
}

struct Message privmsg_msgtab = {
	"PRIVMSG", 0, 0, 0, 0,
	{mg_unreg, {m_privmsg, 0}, {m_privmsg, 0}, mg_ignore, mg_ignore, {m_privmsg, 0}}
};
struct Message notice_msgtab = {
	"NOTICE", 0, 0, 0, 0,
	{mg_unreg, {m_notice, 0}, {m_notice, 0}, {m_notice, 0}, mg_ignore, {m_notice, 0}}
};

mapi_clist_av1 message_clist[] = { &privmsg_msgtab, &notice_msgtab, NULL };

DECLARE_MODULE_AV2(message, modinit, moddeinit, message_clist, NULL, NULL, NULL, NULL, message_desc);

/* Fifteen seconds should be plenty for a client to reply a ctcp */
#define LARGE_CTCP_TIME 15

#define ENTITY_NONE              0
#define ENTITY_CHANNEL           1
#define ENTITY_CHANNEL_OPMOD     2
#define ENTITY_CHANOPS_ON_CHANNEL 3
#define ENTITY_CLIENT            4

struct entity
{
	void *ptr;
	int   type;
	int   flags;
};

static struct entity targets[512];
static int ntargets = 0;

const char *cmdname[MESSAGE_TYPE_COUNT] = {
	[MESSAGE_TYPE_PRIVMSG] = "PRIVMSG",
	[MESSAGE_TYPE_NOTICE]  = "NOTICE",
};

/* ---------------------------------------------------------------------------
 * Forward declarations
 * --------------------------------------------------------------------------- */

static int  build_target_list(enum message_type, struct Client *restrict,
                              struct Client *restrict, const char *restrict,
                              const char *restrict);
static bool duplicate_ptr(void *ptr);
static void msg_channel(enum message_type, struct Client *restrict,
                        struct Client *restrict, struct Channel *restrict,
                        const char *restrict);
static void msg_channel_opmod(enum message_type, struct Client *restrict,
                              struct Client *restrict, struct Channel *restrict,
                              const char *restrict);
static void msg_channel_flags(enum message_type, struct Client *restrict,
                              struct Client *restrict, struct Channel *restrict,
                              int, const char *restrict);
static void msg_client(enum message_type, struct Client *restrict,
                       struct Client *restrict, const char *restrict);
static bool flood_attack_client(enum message_type, struct Client *restrict,
                                struct Client *restrict);
static void handle_special(enum message_type, struct Client *restrict,
                            struct Client *restrict, const char *restrict,
                            const char *restrict);

/* ---------------------------------------------------------------------------
 * m_privmsg / m_notice — thin wrappers, cold since they're just dispatchers
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_privmsg(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
          int parc, const char *parv[])
{
	m_message(MESSAGE_TYPE_PRIVMSG, msgbuf_p, client_p, source_p, parc, parv);
}

static void __attribute__((hot))
m_notice(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
         int parc, const char *parv[])
{
	m_message(MESSAGE_TYPE_NOTICE, msgbuf_p, client_p, source_p, parc, parv);
}

/* ---------------------------------------------------------------------------
 * m_message — core dispatcher, called on every PRIVMSG and NOTICE
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_message(enum message_type msgtype, struct MsgBuf *msgbuf_p,
          struct Client *client_p, struct Client *source_p,
          int parc, const char *parv[])
{
	(void)msgbuf_p;

	if(__builtin_expect(parc < 2 || EmptyString(parv[1]), 0))
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p, form_str(ERR_NORECIPIENT),
			           me.name, source_p->name, cmdname[msgtype]);
		return;
	}

	if(__builtin_expect(parc < 3 || EmptyString(parv[2]), 0))
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
			           me.name, source_p->name);
		return;
	}

	/* End flood grace period unless client is messaging itself (lag-check). */
	if(__builtin_expect(MyClient(source_p) && !IsFloodDone(source_p), 0))
	{
		if(irccmp(source_p->name, parv[1]))
			flood_endgrace(source_p);
	}

	/*
	 * IRCX channel-context nick-list:
	 *   PRIVMSG #chan nick1 [nick2 ...] :text
	 * draft-pfenning-irc-extensions-04 §6.1
	 */
	if(__builtin_expect(MyClient(source_p) && parc >= 4 && IsChanPrefix(*parv[1]), 0))
	{
		struct Channel *chptr = find_channel(parv[1]);
		if(chptr == NULL)
		{
			if(msgtype != MESSAGE_TYPE_NOTICE)
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), parv[1]);
			return;
		}

		if(!can_send(chptr, source_p, NULL))
		{
			if(msgtype != MESSAGE_TYPE_NOTICE)
				sendto_one_numeric(source_p, ERR_CANNOTSENDTOCHAN,
				                   form_str(ERR_CANNOTSENDTOCHAN),
				                   chptr->chname);
			return;
		}

		const char *const nicktext = parv[parc - 1];
		if(EmptyString(nicktext))
		{
			if(msgtype != MESSAGE_TYPE_NOTICE)
				sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
				           me.name, source_p->name);
			return;
		}

		for(int ni = 2; ni < parc - 1; ni++)
		{
			struct Client *target_p = find_named_person(parv[ni]);
			if(target_p == NULL)
			{
				if(msgtype != MESSAGE_TYPE_NOTICE)
					sendto_one_numeric(source_p, ERR_NOSUCHNICK,
					                   form_str(ERR_NOSUCHNICK), parv[ni]);
				continue;
			}
			if(!IsMember(target_p, chptr))
			{
				if(msgtype != MESSAGE_TYPE_NOTICE)
					sendto_one_numeric(source_p, ERR_USERNOTINCHANNEL,
					                   form_str(ERR_USERNOTINCHANNEL),
					                   target_p->name, chptr->chname);
				continue;
			}
			msg_client(msgtype, source_p, target_p, nicktext);
		}
		return;
	}

	if(build_target_list(msgtype, client_p, source_p, parv[1], parv[2]) < 0)
		return;

	for(int i = 0; i < ntargets; i++)
	{
		switch(targets[i].type)
		{
		case ENTITY_CHANNEL:
			msg_channel(msgtype, client_p, source_p,
			            (struct Channel *)targets[i].ptr, parv[2]);
			break;

		case ENTITY_CHANNEL_OPMOD:
			msg_channel_opmod(msgtype, client_p, source_p,
			                  (struct Channel *)targets[i].ptr, parv[2]);
			break;

		case ENTITY_CHANOPS_ON_CHANNEL:
			msg_channel_flags(msgtype, client_p, source_p,
			                  (struct Channel *)targets[i].ptr,
			                  targets[i].flags, parv[2]);
			break;

		case ENTITY_CLIENT:
			msg_client(msgtype, source_p,
			           (struct Client *)targets[i].ptr, parv[2]);
			break;
		}
	}
}

/* ---------------------------------------------------------------------------
 * build_target_list — parse comma-separated target list, populate targets[]
 * --------------------------------------------------------------------------- */

static int __attribute__((hot))
build_target_list(enum message_type msgtype,
                  struct Client *restrict client_p,
                  struct Client *restrict source_p,
                  const char *restrict nicks_channels,
                  const char *restrict text)
{
	char *p;
	char *target_list = LOCAL_COPY(nicks_channels);

	ntargets = 0;

	for(char *nick = op_strtok_r(target_list, ",", &p);
	    nick != NULL;
	    nick = op_strtok_r(NULL, ",", &p))
	{
		/* ----------------------------------------------------------------
		 * Plain channel target — the common case
		 * --------------------------------------------------------------- */
		if(__builtin_expect(IsChanPrefix(*nick), 1))
		{
			/* Ignore send of local channel to a server (should not happen). */
			if(IsServer(client_p) && *nick == '&')
				continue;

			struct Channel *chptr = find_channel(nick);
			if(chptr != NULL)
			{
				if(!duplicate_ptr(chptr))
				{
					if(__builtin_expect(ntargets >= ConfigFileEntry.max_targets, 0))
					{
						sendto_one(source_p, form_str(ERR_TOOMANYTARGETS),
						           me.name, source_p->name, nick);
						return 1;
					}
					targets[ntargets].ptr  = (void *)chptr;
					targets[ntargets++].type = ENTITY_CHANNEL;
				}
			}
			else if(msgtype != MESSAGE_TYPE_NOTICE)
			{
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), nick);
			}
			continue;
		}

		/* ----------------------------------------------------------------
		 * Direct client target
		 * --------------------------------------------------------------- */
		struct Client *target_p = MyClient(source_p)
		                        ? find_named_person(nick)
		                        : find_person(nick);

		if(__builtin_expect(target_p != NULL, 1))
		{
			if(!duplicate_ptr(target_p))
			{
				if(__builtin_expect(ntargets >= ConfigFileEntry.max_targets, 0))
				{
					sendto_one(source_p, form_str(ERR_TOOMANYTARGETS),
					           me.name, source_p->name, nick);
					return 1;
				}
				targets[ntargets].ptr   = (void *)target_p;
				targets[ntargets].type  = ENTITY_CLIENT;
				targets[ntargets++].flags = 0;
			}
			continue;
		}

		/* ----------------------------------------------------------------
		 * @#channel or +#channel prefixed target
		 * --------------------------------------------------------------- */
		int   type        = 0;
		char *with_prefix = nick;

		for(;;)
		{
			if(*nick == '@')
				type |= CHFL_CHANOP;
			else if(*nick == '+')
				type |= CHFL_CHANOP | CHFL_VOICE;
			else
				break;
			nick++;
		}

		if(type != 0)
		{
			if(EmptyString(nick))
			{
				sendto_one(source_p, form_str(ERR_NORECIPIENT),
				           me.name, source_p->name, cmdname[msgtype]);
				continue;
			}

			struct Channel *chptr = find_channel(nick);
			if(chptr != NULL)
			{
				struct membership *msptr = find_channel_membership(chptr, source_p);

				if(!IsServer(source_p) && !IsService(source_p) &&
				   !is_chanop_voiced(msptr))
				{
					sendto_one(source_p, form_str(ERR_CHANOPRIVSNEEDED),
					           get_id(&me, source_p),
					           get_id(source_p, source_p),
					           with_prefix);
					continue;
				}

				if(!duplicate_ptr(chptr))
				{
					if(__builtin_expect(ntargets >= ConfigFileEntry.max_targets, 0))
					{
						sendto_one(source_p, form_str(ERR_TOOMANYTARGETS),
						           me.name, source_p->name, nick);
						return 1;
					}
					targets[ntargets].ptr   = (void *)chptr;
					targets[ntargets].type  = ENTITY_CHANOPS_ON_CHANNEL;
					targets[ntargets++].flags = type;
				}
			}
			else if(msgtype != MESSAGE_TYPE_NOTICE)
			{
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), nick);
			}
			continue;
		}

		/* ----------------------------------------------------------------
		 * =#channel opmod target (server-to-server only)
		 * --------------------------------------------------------------- */
		if(IsServer(client_p) && *nick == '=' && nick[1] == '#')
		{
			nick++;
			struct Channel *chptr = find_channel(nick);
			if(chptr != NULL)
			{
				if(!duplicate_ptr(chptr))
				{
					if(__builtin_expect(ntargets >= ConfigFileEntry.max_targets, 0))
					{
						sendto_one(source_p, form_str(ERR_TOOMANYTARGETS),
						           me.name, source_p->name, nick);
						return 1;
					}
					targets[ntargets].ptr   = (void *)chptr;
					targets[ntargets++].type = ENTITY_CHANNEL_OPMOD;
				}
			}
			else if(msgtype != MESSAGE_TYPE_NOTICE)
			{
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), nick);
			}
			continue;
		}

		/* ----------------------------------------------------------------
		 * user@server or oper $mask specials
		 * --------------------------------------------------------------- */
		if(strchr(nick, '@') || (IsOper(source_p) && *nick == '$'))
		{
			handle_special(msgtype, client_p, source_p, nick, text);
			continue;
		}

		/* ----------------------------------------------------------------
		 * Nothing matched — send error for PRIVMSG only
		 * --------------------------------------------------------------- */
		if(msgtype != MESSAGE_TYPE_NOTICE)
		{
			if(!MyClient(source_p) && IsDigit(*nick))
				sendto_one(source_p,
				           ":%s %d %s * :Target left IRC. "
				           "Failed to deliver: [%.20s]",
				           get_id(&me, source_p), ERR_NOSUCHNICK,
				           get_id(source_p, source_p), text);
			else
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), nick);
		}
	}

	return 1;
}

/* ---------------------------------------------------------------------------
 * duplicate_ptr — O(n) dedup scan over targets[], n is bounded by max_targets
 * --------------------------------------------------------------------------- */

static bool __attribute__((hot))
duplicate_ptr(void *ptr)
{
	for(int i = 0; i < ntargets; i++)
	{
		if(__builtin_expect(targets[i].ptr == ptr, 0))
			return true;
	}
	return false;
}

/* ---------------------------------------------------------------------------
 * msg_channel — deliver a message to a channel
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
msg_channel(enum message_type msgtype,
            struct Client *restrict client_p,
            struct Client *restrict source_p,
            struct Channel *restrict chptr,
            const char *restrict text)
{
	hook_data_privmsg_channel hdata;

	/* Reset idle time on PRIVMSG (not NOTICE) for local clients. */
	if(MyClient(source_p) && msgtype != MESSAGE_TYPE_NOTICE)
		source_p->localClient->last = op_current_time();

	hdata.msgtype  = msgtype;
	hdata.source_p = source_p;
	hdata.chptr    = chptr;
	hdata.text     = text;
	hdata.approved = 0;

	call_hook(h_privmsg_channel, &hdata);

	/* Buffer address may have changed inside the hook. */
	text = hdata.text;

	if(__builtin_expect(hdata.approved != 0, 0))
		return;

	if(__builtin_expect(EmptyString(text), 0))
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
			           me.name, source_p->name);
		return;
	}

	/* Hoist repeated accesses. */
	const char *const chname   = chptr->chname;
	const int         can_send_result = can_send(chptr, source_p, NULL);

	if(__builtin_expect(can_send_result != 0, 1))
	{
		/* Non-OPV local non-oper senders are subject to target-change limits. */
		if(can_send_result != CAN_SEND_OPV && MyClient(source_p) &&
		   !IsOperGeneral(source_p) &&
		   !add_channel_target(source_p, chptr))
		{
			sendto_one(source_p, form_str(ERR_TARGCHANGE),
			           me.name, source_p->name, chname);
			return;
		}

		if(can_send_result == CAN_SEND_OPV ||
		   !flood_attack_channel(msgtype, source_p, chptr))
		{
			/*
			 * Auditorium (+x): messages from non-elevated senders are
			 * only delivered to ops/owners.  Elevated senders (op,
			 * voice, owner) broadcast to all members as normal.
			 */
			int aud_audience = ALL_MEMBERS;
			if(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x']) &&
			   can_send_result != CAN_SEND_OPV)
				aud_audience = ONLY_CHANOPS;

			sendto_channel_flags(client_p, aud_audience, source_p, chptr,
			                     "%s %s :%s", cmdname[msgtype], chname, text);

			/* IRCX LAG: per-channel fake lag, draft-pfenning-irc-extensions-04 §8.3 */
			if(MyClient(source_p) && IsFloodDone(source_p))
			{
				struct Property *lag_p =
					propertyset_find(&chptr->prop_list, "LAG");
				if(lag_p && lag_p->value)
				{
					int lag_val = atoi(lag_p->value);
					if(lag_val > 0 && lag_val <= 2)
						source_p->localClient->sent_parsed +=
							lag_val * ConfigFileEntry.client_flood_message_num;
				}
			}
		}
	}
	else if(chptr->mode.mode & MODE_OPMODERATE &&
	        (!(chptr->mode.mode & MODE_NOPRIVMSGS) || IsMember(source_p, chptr)))
	{
		if(MyClient(source_p) && !IsOperGeneral(source_p) &&
		   !add_channel_target(source_p, chptr))
		{
			sendto_one(source_p, form_str(ERR_TARGCHANGE),
			           me.name, source_p->name, chname);
			return;
		}
		if(!flood_attack_channel(msgtype, source_p, chptr))
			sendto_channel_opmod(client_p, source_p, chptr, cmdname[msgtype], text);
	}
	else
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one_numeric(source_p, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN), chname);
	}
}

/* ---------------------------------------------------------------------------
 * msg_channel_opmod — deliver an opmod-gated message
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
msg_channel_opmod(enum message_type msgtype,
                  struct Client *restrict client_p,
                  struct Client *restrict source_p,
                  struct Channel *restrict chptr,
                  const char *restrict text)
{
	hook_data_privmsg_channel hdata;

	hdata.msgtype  = msgtype;
	hdata.source_p = source_p;
	hdata.chptr    = chptr;
	hdata.text     = text;
	hdata.approved = 0;

	call_hook(h_privmsg_channel, &hdata);

	text = hdata.text;

	if(__builtin_expect(hdata.approved != 0, 0))
		return;

	if(__builtin_expect(EmptyString(text), 0))
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
			           me.name, source_p->name);
		return;
	}

	if(chptr->mode.mode & MODE_OPMODERATE &&
	   (!(chptr->mode.mode & MODE_NOPRIVMSGS) || IsMember(source_p, chptr)))
	{
		if(!flood_attack_channel(msgtype, source_p, chptr))
			sendto_channel_opmod(client_p, source_p, chptr, cmdname[msgtype], text);
	}
	else
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one_numeric(source_p, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN), chptr->chname);
	}
}

/* ---------------------------------------------------------------------------
 * msg_channel_flags — deliver a message to chanops or voiced members
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
msg_channel_flags(enum message_type msgtype,
                  struct Client *restrict client_p,
                  struct Client *restrict source_p,
                  struct Channel *restrict chptr,
                  int flags,
                  const char *restrict text)
{
	hook_data_privmsg_channel hdata;

	const int  type = (flags & CHFL_VOICE) ? ONLY_CHANOPSVOICED : ONLY_CHANOPS;
	const char c    = (flags & CHFL_VOICE) ? '+'               : '@';

	if(MyClient(source_p) && msgtype != MESSAGE_TYPE_NOTICE)
		source_p->localClient->last = op_current_time();

	hdata.msgtype  = msgtype;
	hdata.source_p = source_p;
	hdata.chptr    = chptr;
	hdata.text     = text;
	hdata.approved = 0;

	call_hook(h_privmsg_channel, &hdata);

	text = hdata.text;

	if(__builtin_expect(hdata.approved != 0, 0))
		return;

	if(__builtin_expect(EmptyString(text), 0))
	{
		if(msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
			           me.name, source_p->name);
		return;
	}

	sendto_channel_flags(client_p, type, source_p, chptr,
	                     "%s %c%s :%s", cmdname[msgtype], c, chptr->chname, text);
}

/* ---------------------------------------------------------------------------
 * msg_client — deliver a message to a single user
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
msg_client(enum message_type msgtype,
           struct Client *restrict source_p,
           struct Client *restrict target_p,
           const char *restrict text)
{
	hook_data_privmsg_user hdata;

	if(__builtin_expect(MyClient(source_p), 1))
	{
		/* Reset idle time for PRIVMSG (not NOTICE). */
		if(msgtype != MESSAGE_TYPE_NOTICE)
			source_p->localClient->last = op_current_time();

		/* cprivmsg/cnotice exemption: shared channel with voiced/op status. */
		const int do_floodcount = !IsOperGeneral(source_p) &&
		                          !find_allowing_channel(source_p, target_p);

		/*
		 * Target-change tracking: skip for NOTICE CTCP replies to prevent
		 * flooding other users' target slots via gratuitous CTCPs.
		 */
		if((msgtype != MESSAGE_TYPE_NOTICE || *text != '\001') &&
		   ConfigFileEntry.target_change && do_floodcount)
		{
			if(!add_target(source_p, target_p))
			{
				sendto_one(source_p, form_str(ERR_TARGCHANGE),
				           me.name, source_p->name, target_p->name);
				return;
			}
		}

		/* Large CTCP exemption from flood counting within the reply window. */
		if(do_floodcount && msgtype == MESSAGE_TYPE_NOTICE &&
		   *text == '\001' &&
		   target_p->large_ctcp_sent + LARGE_CTCP_TIME >= op_current_time())
		{
			/* exempted — fall through without flood check */
		}
		else if(do_floodcount && flood_attack_client(msgtype, source_p, target_p))
		{
			return;
		}
	}
	else if(__builtin_expect(source_p->from == target_p->from, 0))
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
		                       "Send message to %s[%s] dropped from %s(Fake Dir)",
		                       target_p->name, target_p->from->name,
		                       source_p->name);
		return;
	}

	/* Away notification for direct PRIVMSG from locally-connected client. */
	if(MyConnect(source_p) && msgtype != MESSAGE_TYPE_NOTICE &&
	   target_p->user && target_p->user->away)
	{
		sendto_one_numeric(source_p, RPL_AWAY, form_str(RPL_AWAY),
		                   target_p->name, target_p->user->away);
	}

	hdata.msgtype  = msgtype;
	hdata.source_p = source_p;
	hdata.target_p = target_p;
	hdata.text     = text;
	hdata.approved = 0;

	call_hook(h_privmsg_user, &hdata);

	text = hdata.text;

	if(__builtin_expect(hdata.approved != 0, 0))
		return;

	if(MyClient(target_p))
	{
		if(__builtin_expect(EmptyString(text), 0))
		{
			if(msgtype != MESSAGE_TYPE_NOTICE)
				sendto_one(source_p, form_str(ERR_NOTEXTTOSEND),
				           me.name, source_p->name);
			return;
		}
		add_reply_target(target_p, source_p);
	}

	sendto_anywhere(target_p, source_p, cmdname[msgtype], ":%s", text);

	/*
	 * Echo back after the hook so the echo carries the same msgid and
	 * post-hook text that the recipient sees.  Per IRCv3 echo-message spec,
	 * we echo only the final delivered form and never echo blocked messages.
	 */
	if(MyClient(source_p) && IsCapable(source_p, CLICAP_ECHO_MESSAGE) &&
	   target_p != source_p)
	{
		sendto_anywhere_echo(target_p, source_p, cmdname[msgtype], ":%s", text);
	}
}

/* ---------------------------------------------------------------------------
 * flood_attack_client — rate-limit incoming messages to a single target
 * --------------------------------------------------------------------------- */

static bool __attribute__((hot))
flood_attack_client(enum message_type msgtype,
                    struct Client *restrict source_p,
                    struct Client *restrict target_p)
{
	/*
	 * Services can receive many messages legitimately and may be reached
	 * without rate limiting via aliases and user@server addressing.
	 */
	if(!GlobalSetOptions.floodcount || !IsClient(source_p) ||
	   source_p == target_p || IsService(target_p))
		return false;

	const time_t now = op_current_time();

	if((target_p->first_received_message_time + 1) < now)
	{
		int delta = (int)(now - target_p->first_received_message_time);
		target_p->received_number_of_privmsgs -= delta;
		target_p->first_received_message_time  = now;
		if(target_p->received_number_of_privmsgs <= 0)
		{
			target_p->received_number_of_privmsgs = 0;
			target_p->flood_noticed               = 0;
		}
	}

	if(__builtin_expect(
	       target_p->received_number_of_privmsgs >= GlobalSetOptions.floodcount ||
	       target_p->flood_noticed,
	       0))
	{
		if(target_p->flood_noticed == 0)
		{
			sendto_realops_snomask(SNO_BOTS, L_NETWIDE,
			                       "Possible Flooder %s[%s@%s] on %s target: %s",
			                       source_p->name, source_p->username,
			                       source_p->orighost,
			                       source_p->servptr->name, target_p->name);
			target_p->flood_noticed = 1;
			target_p->received_number_of_privmsgs += 2;
		}

		if(MyClient(source_p) && msgtype != MESSAGE_TYPE_NOTICE)
			sendto_one(source_p,
			           ":%s NOTICE %s :*** Message to %s throttled due to flooding",
			           me.name, source_p->name, target_p->name);
		return true;
	}

	target_p->received_number_of_privmsgs++;
	return false;
}

/* ---------------------------------------------------------------------------
 * expire_tgchange — periodic timer to reap expired tgchange entries
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
expire_tgchange(void *unused)
{
	(void)unused;
	tgchange        *target;
	op_dlink_node   *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, tgchange_list.head)
	{
		target = ptr->data;
		if(target->expiry < op_current_time())
		{
			op_dlinkDelete(ptr, &tgchange_list);
			op_radixtree_delete(tgchange_tree, target->ip);
			op_free(target->ip);
			op_free(target);
		}
	}
}

/* ---------------------------------------------------------------------------
 * handle_special — oper $mask broadcasts and user@server routing
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
handle_special(enum message_type msgtype,
               struct Client *restrict client_p,
               struct Client *restrict source_p,
               const char *restrict nick,
               const char *restrict text)
{
	/* user[%host]@server addressed? */
	const char *at = strchr(nick, '@');
	if(at != NULL)
	{
		struct Client *target_p = find_server(source_p, at + 1);
		if(target_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHSERVER,
			                   form_str(ERR_NOSUCHSERVER), at + 1);
			return;
		}

		if(!IsOper(source_p))
		{
			if(strchr(nick, '%') || strncmp(nick, "opers", 5) == 0)
			{
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), nick);
				return;
			}
		}

		/* Forward to a remote server. */
		if(!IsMe(target_p))
		{
			sendto_one(target_p, ":%s %s %s :%s",
			           get_id(source_p, target_p), cmdname[msgtype], nick, text);
			return;
		}

		/* Local: check for opers@our.server */
		if(strncmp(nick, "opers@", 6) == 0)
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			                       "To opers: From: %s: %s",
			                       source_p->name, text);
			return;
		}

		sendto_one_numeric(source_p, ERR_NOSUCHNICK,
		                   form_str(ERR_NOSUCHNICK), nick);
		return;
	}

	/* Oper $mask or $#host-mask broadcast. */
	if(IsOper(source_p) && *nick == '$')
	{
		if(*(nick + 1) == '$' || *(nick + 1) == '#')
		{
			nick++;
		}
		else if(MyOper(source_p))
		{
			sendto_one(source_p,
			           ":%s NOTICE %s :The command %s %s is no longer supported,"
			           " please use $%s",
			           me.name, source_p->name, cmdname[msgtype], nick, nick);
			return;
		}

		if(MyClient(source_p) && !IsOperMassNotice(source_p))
		{
			sendto_one(source_p, form_str(ERR_NOPRIVS),
			           me.name, source_p->name, "mass_notice");
			return;
		}

		sendto_match_butone(IsServer(client_p) ? client_p : NULL, source_p,
		                    nick + 1,
		                    (*nick == '#') ? MATCH_HOST : MATCH_SERVER,
		                    "%s $%s :%s", cmdname[msgtype], nick, text);

		if(msgtype != MESSAGE_TYPE_NOTICE && *text == '\001')
			source_p->large_ctcp_sent = op_current_time();
	}
}
