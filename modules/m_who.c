/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_who.c: Shows who is on a channel.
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
 */
#include "stdinc.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "send.h"
#include "match.h"
#include "s_conf.h"
#include "logger.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "packet.h"
#include "s_newconf.h"
#include "ratelimit.h"
#include "supported.h"
#include "chmode.h"

#define FIELD_CHANNEL    0x0001
#define FIELD_HOP        0x0002
#define FIELD_FLAGS      0x0004
#define FIELD_HOST       0x0008
#define FIELD_IP         0x0010
#define FIELD_IDLE       0x0020
#define FIELD_NICK       0x0040
#define FIELD_INFO       0x0080
#define FIELD_SERVER     0x0100
#define FIELD_QUERYTYPE  0x0200 /* cookie for client */
#define FIELD_USER       0x0400
#define FIELD_ACCOUNT    0x0800
#define FIELD_OPLEVEL    0x1000 /* meaningless and stupid, but whatever */

static const char who_desc[] =
	"Provides the WHO command to display information for users on a channel";

struct who_format
{
	int fields;
	const char *querytype;
};

static void m_who(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void m_whox(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static void do_who_on_channel(struct Client *source_p, struct Channel *chptr,
			      int server_oper, int member,
			      struct who_format *fmt);
static void who_global(struct Client *source_p, const char *mask, int server_oper, int operspy, struct who_format *fmt);
static void do_who(struct Client *source_p,
		   struct Client *target_p, struct membership *msptr,
		   struct who_format *fmt);
static void execute_who_query(struct Client *source_p, int parc, const char *parv[],
			      struct who_format *fmt);

/* Default WHOX field set: channel, user, host, server, nick, flags, hop, realname.
 * Used when WHOX is sent without an explicit %-format string. */
#define WHOX_DEFAULT_FIELDS \
	(FIELD_CHANNEL | FIELD_USER | FIELD_HOST | FIELD_SERVER | \
	 FIELD_NICK | FIELD_FLAGS | FIELD_HOP | FIELD_INFO)

struct Message who_msgtab = {
	"WHO", 0, 0, 0, 0,
	{mg_unreg, {m_who, 2}, mg_ignore, mg_ignore, mg_ignore, {m_who, 2}}
};

/* WHOX always uses 354 RPL_WHOSPCRPL format.  If no %-fields are specified
 * the full standard field set is used rather than falling back to 352. */
struct Message whox_msgtab = {
	"WHOX", 0, 0, 0, 0,
	{mg_unreg, {m_whox, 2}, mg_ignore, mg_ignore, mg_ignore, {m_whox, 2}}
};

static int
_modinit(void)
{
	add_isupport("WHOX", isupport_string, "");
	return 0;
}

static void
_moddeinit(void)
{
	delete_isupport("WHOX");
}

mapi_clist_av1 who_clist[] = { &who_msgtab, &whox_msgtab, NULL };
DECLARE_MODULE_AV2(who, _modinit, _moddeinit, who_clist, NULL, NULL, NULL, NULL, who_desc);

/*
 * parse_who_format - parse %-format fields from a WHO/WHOX flags string.
 *
 * Fills in fmt->fields and fmt->querytype from the part of flags_str
 * starting after '%'.  No-op if flags_str is NULL or has no '%'.
 * Returns true if a '%' format was found and parsed.
 */
static bool
parse_who_format(const char *flags_str, struct who_format *fmt)
{
	if (flags_str == NULL)
		return false;

	const char *s = strchr(flags_str, '%');
	if (s == NULL)
		return false;

	s++;
	for (; *s != '\0'; s++)
	{
		switch (*s)
		{
			case 'c': fmt->fields |= FIELD_CHANNEL;   break;
			case 'd': fmt->fields |= FIELD_HOP;       break;
			case 'f': fmt->fields |= FIELD_FLAGS;     break;
			case 'h': fmt->fields |= FIELD_HOST;      break;
			case 'i': fmt->fields |= FIELD_IP;        break;
			case 'l': fmt->fields |= FIELD_IDLE;      break;
			case 'n': fmt->fields |= FIELD_NICK;      break;
			case 'r': fmt->fields |= FIELD_INFO;      break;
			case 's': fmt->fields |= FIELD_SERVER;    break;
			case 't': fmt->fields |= FIELD_QUERYTYPE; break;
			case 'u': fmt->fields |= FIELD_USER;      break;
			case 'a': fmt->fields |= FIELD_ACCOUNT;   break;
			case 'o': fmt->fields |= FIELD_OPLEVEL;   break;
			case ',':
				s++;
				fmt->querytype = s;
				s += strlen(s);
				s--;
				break;
		}
	}

	if (EmptyString(fmt->querytype) || strlen(fmt->querytype) > 3)
		fmt->querytype = "0";

	return true;
}

/*
 * execute_who_query - shared query engine for WHO and WHOX.
 *
 * parv[1] = mask (channel name, nick, or pattern)
 * parv[2] = optional flag/format string
 * fmt     = pre-filled format (fields/querytype already set by caller)
 */
static void
execute_who_query(struct Client *source_p, int parc, const char *parv[],
		  struct who_format *fmt)
{
	static time_t last_used = 0;
	struct Client *target_p;
	struct membership *msptr;
	op_dlink_node *lp;
	struct Channel *chptr = NULL;
	int server_oper = parc > 2 ? (*parv[2] == 'o') : 0;
	int member;
	int operspy = 0;
	char maskcopy[512];

	op_strlcpy(maskcopy, parv[1], sizeof maskcopy);
	char *mask = maskcopy;
	collapse(mask);

	/* '/who *' — first channel the requester is in */
	if((*(mask + 1) == '\0') && (*mask == '*'))
	{
		if(source_p->user == NULL)
			return;

		if((lp = source_p->user->channel.head) != NULL)
		{
			msptr = lp->data;
			do_who_on_channel(source_p, msptr->chptr, server_oper, true, fmt);
		}

		sendto_one(source_p, form_str(RPL_ENDOFWHO),
			   me.name, source_p->name, "*");
		return;
	}

	if(IsOperSpy(source_p) && *mask == '!')
	{
		mask++;
		operspy = 1;

		if(EmptyString(mask))
		{
			sendto_one(source_p, form_str(RPL_ENDOFWHO),
					me.name, source_p->name, parv[1]);
			return;
		}
	}

	/* '/who #some_channel' */
	if(IsChannelName(mask))
	{
		chptr = find_channel(parv[1] + operspy);

		if(chptr != NULL)
		{
			if (!IsOperGeneral(source_p) && !ratelimit_client_who(source_p, op_dlink_list_length(&chptr->members)/50))
			{
				sendto_one(source_p, form_str(RPL_LOAD2HI),
						me.name, source_p->name, "WHO");
				sendto_one(source_p, form_str(RPL_ENDOFWHO),
					   me.name, source_p->name, "*");
				return;
			}

			if(operspy)
				report_operspy(source_p, "WHO", chptr->chname);

			if(IsMember(source_p, chptr) || operspy)
				do_who_on_channel(source_p, chptr, server_oper, true, fmt);
			else if(!SecretChannel(chptr))
				do_who_on_channel(source_p, chptr, server_oper, false, fmt);
		}

		sendto_one(source_p, form_str(RPL_ENDOFWHO),
			   me.name, source_p->name, parv[1] + operspy);
		return;
	}

	/* '/who nick' */
	if(((target_p = find_named_person(mask)) != NULL) &&
	   (!server_oper || SeesOper(target_p, source_p)))
	{
		int isinvis = IsInvisible(target_p);
		OP_DLINK_FOREACH(lp, target_p->user->channel.head)
		{
			msptr = lp->data;
			chptr = msptr->chptr;
			member = IsMember(source_p, chptr);
			if(isinvis && !member)
				continue;
			if(member || (!isinvis && PubChannel(chptr)))
				break;
		}

		if(lp != NULL)
			do_who(source_p, target_p, lp->data, fmt);
		else
			do_who(source_p, target_p, NULL, fmt);

		sendto_one(source_p, form_str(RPL_ENDOFWHO),
			   me.name, source_p->name, mask);
		return;
	}

	if(!IsFloodDone(source_p))
		flood_endgrace(source_p);

	/* Global WHO — rate-limited for non-opers. */
	if(!IsOperGeneral(source_p))
	{
		if((last_used + ConfigFileEntry.pace_wait) > op_current_time() || !ratelimit_client(source_p, 1))
		{
			sendto_one(source_p, form_str(RPL_LOAD2HI),
					me.name, source_p->name, "WHO");
			sendto_one(source_p, form_str(RPL_ENDOFWHO),
				   me.name, source_p->name, "*");
			return;
		}
		else
			last_used = op_current_time();
	}

	if(IsOperSpy(source_p) && ConfigFileEntry.operspy_dont_care_user_info)
		operspy = 1;

	if((*(mask + 1) == '\0') && (*mask == '0'))
		who_global(source_p, NULL, server_oper, 0, fmt);
	else
		who_global(source_p, mask, server_oper, operspy, fmt);

	sendto_one(source_p, form_str(RPL_ENDOFWHO),
		   me.name, source_p->name, mask);
}

/*
** m_who
**      parv[1] = nickname mask list
**      parv[2] = additional selection flag and format options
**
** Uses 352 RPL_WHOREPLY by default; 354 RPL_WHOSPCRPL when %-fields given.
*/
static void
m_who(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	struct who_format fmt = { .fields = 0, .querytype = NULL };

	if (parc > 2)
		parse_who_format(parv[2], &fmt);

	execute_who_query(source_p, parc, parv, &fmt);
}

/*
** m_whox
**      parv[1] = nickname mask list
**      parv[2] = %-format fields (e.g. "%hnrsufc,42")
**
** Always uses 354 RPL_WHOSPCRPL.  If no %-fields are specified the full
** standard field set is used so clients always get extended replies.
*/
static void
m_whox(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	struct who_format fmt = { .fields = 0, .querytype = NULL };

	if (parc > 2)
		parse_who_format(parv[2], &fmt);

	/* WHOX always produces 354; if the client gave no %-fields, use the
	 * default field set so do_who() never falls back to 352. */
	if (fmt.fields == 0)
		fmt.fields = WHOX_DEFAULT_FIELDS;

	execute_who_query(source_p, parc, parv, &fmt);
}

/* who_common_channel
 * inputs	- pointer to client requesting who
 * 		- pointer to channel member chain.
 *		- char * mask to match
 *		- int if oper on a server or not
 *		- pointer to int maxmatches
 *		- format options
 * output	- NONE
 * side effects - lists matching invisible clients on specified channel,
 * 		  marks matched clients.
 */
static void
who_common_channel(struct Client *source_p, struct Channel *chptr,
		   const char *mask, int server_oper, int *maxmatches,
		   struct who_format *fmt)
{
	struct membership *msptr;
	struct Client *target_p;
	op_dlink_node *ptr;

	/*
	 * Auditorium (+x): non-op members are hidden from other non-ops
	 * even in a global/common-channel WHO scan.
	 */
	bool auditorium = false;
	if(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x']) &&
	   !IsOperGeneral(source_p))
	{
		struct membership *my_msptr = find_channel_membership(chptr, source_p);
		if(my_msptr != NULL && !is_chanop_voiced(my_msptr))
			auditorium = true;
	}

	OP_DLINK_FOREACH(ptr, chptr->members.head)
	{
		msptr = ptr->data;
		target_p = msptr->client_p;

		if(!IsInvisible(target_p) || IsMarked(target_p))
			continue;

		if(server_oper && !SeesOper(target_p, source_p))
			continue;

		/* Auditorium: hide non-op members from other non-ops. */
		if(auditorium && !is_chanop_voiced(msptr) && target_p != source_p)
			continue;

		SetMark(target_p);

		if(*maxmatches > 0)
		{
			if((mask == NULL) ||
					match(mask, target_p->name) || match(mask, target_p->username) ||
					match(mask, target_p->host) || match(mask, target_p->servptr->name) ||
					(IsOperGeneral(source_p) && match(mask, target_p->orighost)) ||
					match(mask, target_p->info))
			{
				do_who(source_p, target_p, NULL, fmt);
				--(*maxmatches);
			}
		}
	}
}

/*
 * who_global
 *
 * inputs	- pointer to client requesting who
 *		- char * mask to match
 *		- int if oper on a server or not
 *		- int if operspy or not
 *		- format options
 * output	- NONE
 * side effects - do a global scan of all clients looking for match
 *		  this is slightly expensive on EFnet ...
 *		  marks assumed cleared for all clients initially
 *		  and will be left cleared on return
 */
static void
who_global(struct Client *source_p, const char *mask, int server_oper, int operspy, struct who_format *fmt)
{
	struct membership *msptr;
	struct Client *target_p;
	op_dlink_node *lp, *ptr;
	int maxmatches = 500;

	/* first, list all matching INvisible clients on common channels
	 * if this is not an operspy who
	 */
	if(!operspy)
	{
		OP_DLINK_FOREACH(lp, source_p->user->channel.head)
		{
			msptr = lp->data;
			who_common_channel(source_p, msptr->chptr, mask, server_oper, &maxmatches, fmt);
		}
	}
	else if (!ConfigFileEntry.operspy_dont_care_user_info)
		report_operspy(source_p, "WHO", mask);

	/* second, list all matching visible clients and clear all marks
	 * on invisible clients
	 * if this is an operspy who, list all matching clients, no need
	 * to clear marks
	 */
	OP_DLINK_FOREACH(ptr, global_client_list.head)
	{
		target_p = ptr->data;
		if(!IsPerson(target_p))
			continue;

		if(IsInvisible(target_p) && !operspy && target_p != source_p)
		{
			ClearMark(target_p);
			continue;
		}

		if(server_oper && !SeesOper(target_p, source_p))
			continue;

		if(maxmatches > 0)
		{
			if(!mask ||
					match(mask, target_p->name) || match(mask, target_p->username) ||
					match(mask, target_p->host) || match(mask, target_p->servptr->name) ||
					(IsOperGeneral(source_p) && match(mask, target_p->orighost)) ||
					match(mask, target_p->info))
			{
				do_who(source_p, target_p, NULL, fmt);
				--maxmatches;
			}
		}
	}

	if (maxmatches <= 0)
		sendto_one(source_p,
			form_str(ERR_TOOMANYMATCHES),
			me.name, source_p->name, "WHO");
}

/*
 * do_who_on_channel
 *
 * inputs	- pointer to client requesting who
 *		- pointer to channel to do who on
 *		- The "real name" of this channel
 *		- int if source_p is a server oper or not
 *		- int if client is member or not
 *		- format options
 * output	- NONE
 * side effects - do a who on given channel
 */
static void
do_who_on_channel(struct Client *source_p, struct Channel *chptr,
		  int server_oper, int member, struct who_format *fmt)
{
	struct Client *target_p;
	struct membership *msptr;
	op_dlink_node *ptr;

	/*
	 * Auditorium (+x): non-op members may not see other non-op members.
	 * Opers always see everyone.
	 */
	bool auditorium = false;
	if(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x']) &&
	   !IsOperGeneral(source_p))
	{
		struct membership *my_msptr = find_channel_membership(chptr, source_p);
		if(my_msptr != NULL && !is_chanop_voiced(my_msptr))
			auditorium = true;
	}

	OP_DLINK_FOREACH(ptr, chptr->members.head)
	{
		msptr = ptr->data;
		target_p = msptr->client_p;

		if(server_oper && !SeesOper(target_p, source_p))
			continue;

		/* Auditorium: hide non-op members from other non-ops. */
		if(auditorium && !is_chanop_voiced(msptr) && target_p != source_p)
			continue;

		if(member || !IsInvisible(target_p))
			do_who(source_p, target_p, msptr, fmt);
	}
}

/*
 * append_format
 *
 * inputs	- pointer to buffer
 *		- size of buffer
 *		- pointer to position
 *		- format string
 *		- arguments for format
 * output	- NONE
 * side effects - position incremented, possibly beyond size of buffer
 *		  this allows detecting overflow
 */
static void
append_format(char *buf, size_t bufsize, size_t *pos, const char *fmt, ...)
{
	size_t max, result;
	va_list ap;

	max = *pos >= bufsize ? 0 : bufsize - *pos;
	va_start(ap, fmt);
	result = vsnprintf(buf + *pos, max, fmt, ap);
	va_end(ap);
	*pos += result;
}

/*
 * do_who
 *
 * inputs	- pointer to client requesting who
 *		- pointer to client to do who on
 *		- channel membership or NULL
 *		- format options
 * output	- NONE
 * side effects - do a who on given person
 */

static void
do_who(struct Client *source_p, struct Client *target_p, struct membership *msptr, struct who_format *fmt)
{
	char status[16];
	char str[510 + 1]; /* linebuf.c will add \r\n */
	size_t pos;
	const char *q;

	snprintf(status, sizeof(status), "%c%s%s",
		 target_p->user->away ? 'G' : 'H',
		 SeesOper(target_p, source_p) ? "*" : "",
		 msptr ? find_channel_status(msptr, fmt->fields || IsCapable(source_p, CLICAP_MULTI_PREFIX)) : "");

	if (fmt->fields == 0)
		sendto_one(source_p, form_str(RPL_WHOREPLY), me.name,
			   source_p->name, msptr ? msptr->chptr->chname : "*",
			   target_p->username, target_p->host,
			   target_p->servptr->name, target_p->name, status,
			   ConfigServerHide.flatten_links && !IsOperGeneral(source_p) && !IsExemptShide(source_p) ? 0 : target_p->hopcount,
			   target_p->info);
	else
	{
		str[0] = '\0';
		pos = 0;
		append_format(str, sizeof str, &pos, ":%s %d %s",
				me.name, RPL_WHOSPCRPL, source_p->name);
		if (fmt->fields & FIELD_QUERYTYPE)
			append_format(str, sizeof str, &pos, " %s", fmt->querytype);
		if (fmt->fields & FIELD_CHANNEL)
			append_format(str, sizeof str, &pos, " %s", msptr ? msptr->chptr->chname : "*");
		if (fmt->fields & FIELD_USER)
			append_format(str, sizeof str, &pos, " %s", target_p->username);
		if (fmt->fields & FIELD_IP)
		{
			if (show_ip(source_p, target_p) && !EmptyString(target_p->sockhost) && strcmp(target_p->sockhost, "0"))
				append_format(str, sizeof str, &pos, " %s", target_p->sockhost);
			else
				append_format(str, sizeof str, &pos, " %s", "255.255.255.255");
		}
		if (fmt->fields & FIELD_HOST)
			append_format(str, sizeof str, &pos, " %s", target_p->host);
		if (fmt->fields & FIELD_SERVER)
			append_format(str, sizeof str, &pos, " %s", target_p->servptr->name);
		if (fmt->fields & FIELD_NICK)
			append_format(str, sizeof str, &pos, " %s", target_p->name);
		if (fmt->fields & FIELD_FLAGS)
			append_format(str, sizeof str, &pos, " %s", status);
		if (fmt->fields & FIELD_HOP)
			append_format(str, sizeof str, &pos, " %d", ConfigServerHide.flatten_links && !IsOperGeneral(source_p) && !IsExemptShide(source_p) ? 0 : target_p->hopcount);
		if (fmt->fields & FIELD_IDLE)
			append_format(str, sizeof str, &pos, " %d", (int)(MyClient(target_p) ? op_current_time() - target_p->localClient->last : 0));
		if (fmt->fields & FIELD_ACCOUNT)
		{
			/* display as in whois */
			q = target_p->user->suser;
			if (!EmptyString(q))
			{
				while(IsDigit(*q))
					q++;
				if(*q == '\0')
					q = target_p->user->suser;
			}
			else
				q = "0";
			append_format(str, sizeof str, &pos, " %s", q);
		}
		if (fmt->fields & FIELD_OPLEVEL)
			append_format(str, sizeof str, &pos, " %s", is_chanop(msptr) ? "999" : "n/a");
		if (fmt->fields & FIELD_INFO)
			append_format(str, sizeof str, &pos, " :%s", target_p->info);

		if (pos >= sizeof str)
		{
			static bool warned = false;
			if (!warned)
				sendto_realops_snomask(SNO_DEBUG, L_NETWIDE,
						"WHOX overflow while sending information about %s to %s",
						target_p->name, source_p->name);
			warned = true;
		}
		sendto_one(source_p, "%s", str);
	}
}
