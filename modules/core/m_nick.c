/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_nick.c: Sets a users nick.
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
 *  $Id: m_nick.c 1885 2006-08-28 10:09:50Z jilles $
 */

#include "stdinc.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_stats.h"
#include "s_user.h"
#include "whowas.h"
#include "s_serv.h"
#include "send.h"
#include "channel.h"
#include "logger.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "packet.h"
#include "scache.h"
#include "s_newconf.h"
#include "monitor.h"
#include "s_assert.h"

/*
 * Give all UID nicks the same TS.  This ensures nick TS is always the same on
 * all servers for each nick-user pair, even if a user with a UID nick changes
 * nick but is collided again (the server detecting the collision will not
 * propagate the nick change further). -- jilles
 */
#define SAVE_NICKTS 100

/* ---------------------------------------------------------------------------
 * Forward declarations
 * --------------------------------------------------------------------------- */

static void mr_nick(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void m_nick(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mc_nick(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_nick(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_uid(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_euid(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_save(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static bool can_save(struct Client *);
static void save_user(struct Client *, struct Client *, struct Client *);
static void bad_nickname(struct Client *, const char *);
static void change_remote_nick(struct Client *, struct Client *, time_t, const char *, int);
static bool clean_username(const char *restrict);
static bool clean_host(const char *restrict);
static bool clean_uid(const char *restrict uid, const char *restrict sid);
static void set_initial_nick(struct Client *, struct Client *, char *);
static void change_local_nick(struct Client *, struct Client *, char *, int);
static void register_client(struct Client *, struct Client *, const char *,
                             time_t, int, const char **);
static void perform_nick_collides(struct Client *, struct Client *, struct Client *,
                                  int, const char **, time_t, const char *, const char *);
static void perform_nickchange_collides(struct Client *, struct Client *, struct Client *,
                                        int, const char **, time_t, const char *);

/* ---------------------------------------------------------------------------
 * Module hook handles
 * --------------------------------------------------------------------------- */

static int h_local_nick_change;
static int h_remote_nick_change;

/* ---------------------------------------------------------------------------
 * Message table entries
 * --------------------------------------------------------------------------- */

struct Message nick_msgtab = {
	"NICK", 0, 0, 0, 0,
	{{mr_nick, 0}, {m_nick, 0}, {mc_nick, 3}, {ms_nick, 0}, mg_ignore, {m_nick, 0}}
};
struct Message uid_msgtab = {
	"UID", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, {ms_uid, 9}, mg_ignore, mg_ignore}
};
struct Message euid_msgtab = {
	"EUID", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, {ms_euid, 12}, mg_ignore, mg_ignore}
};
struct Message save_msgtab = {
	"SAVE", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, {ms_save, 3}, mg_ignore, mg_ignore}
};

mapi_clist_av1 nick_clist[] = { &nick_msgtab, &uid_msgtab, &euid_msgtab,
	&save_msgtab, NULL };

mapi_hlist_av1 nick_hlist[] = {
	{ "local_nick_change",  &h_local_nick_change  },
	{ "remote_nick_change", &h_remote_nick_change },
	{ NULL, NULL }
};

static const char nick_desc[] =
	"Provides the NICK client and server commands as well as the UID, EUID, and SAVE TS6 server commands";

DECLARE_MODULE_AV2(nick, NULL, NULL, nick_clist, nick_hlist, NULL, NULL, NULL, nick_desc);

/* ---------------------------------------------------------------------------
 * mr_nick — pre-registration nick assignment
 *   parv[1] = nickname
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
mr_nick(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;

	/* Reject if the connection has already been assigned a server/UID id. */
	if(strlen(client_p->id) == 3 ||
	   (source_p->preClient && !EmptyString(source_p->preClient->id)))
	{
		exit_client(client_p, client_p, client_p,
		            "Mixing client and server protocol");
		return;
	}

	if(__builtin_expect(parc < 2 || EmptyString(parv[1]), 0))
	{
		const char *cur_name = EmptyString(source_p->name) ? "*" : source_p->name;
		sendto_one(source_p, form_str(ERR_NONICKNAMEGIVEN),
		           me.name, cur_name);
		return;
	}

	/* Reject oversized nicks — truncation is not valid. */
	if(__builtin_expect(strlen(parv[1]) >= (size_t)ConfigFileEntry.nicklen, 0))
	{
		const char *cur_name = EmptyString(source_p->name) ? "*" : source_p->name;
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, cur_name, parv[1]);
		return;
	}

	char nick[NICKLEN];
	op_strlcpy(nick, parv[1], ConfigFileEntry.nicklen);

	if(!clean_nick(nick, 1, IsIRCX(source_p)))
	{
		const char *cur_name = EmptyString(source_p->name) ? "*" : source_p->name;
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, cur_name, parv[1]);
		return;
	}

	if(is_builtin_resv(nick) || find_nick_resv(nick))
	{
		const char *cur_name = EmptyString(source_p->name) ? "*" : source_p->name;
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, cur_name, nick);
		return;
	}

	if(op_dictionary_find(nd_dict, nick))
	{
		const char *cur_name = EmptyString(source_p->name) ? "*" : source_p->name;
		sendto_one(source_p, form_str(ERR_UNAVAILRESOURCE),
		           me.name, cur_name, nick);
		return;
	}

	struct Client *target_p = find_named_client(nick);
	if(target_p == NULL)
		set_initial_nick(client_p, source_p, nick);
	else if(source_p == target_p)
		op_strlcpy(source_p->name, nick, sizeof(source_p->name));
	else
		sendto_one(source_p, form_str(ERR_NICKNAMEINUSE), me.name, "*", nick);
}

/* ---------------------------------------------------------------------------
 * m_nick — registered local client nick change
 *   parv[1] = nickname
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_nick(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	(void)msgbuf_p;

	if(__builtin_expect(parc < 2 || EmptyString(parv[1]), 0))
	{
		sendto_one(source_p, form_str(ERR_NONICKNAMEGIVEN),
		           me.name, source_p->name);
		return;
	}

	if(!IsFloodDone(source_p))
		flood_endgrace(source_p);

	if(__builtin_expect(strlen(parv[1]) >= (size_t)ConfigFileEntry.nicklen, 0))
	{
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, source_p->name, parv[1]);
		return;
	}

	char nick[NICKLEN];
	op_strlcpy(nick, parv[1], ConfigFileEntry.nicklen);

	if(!clean_nick(nick, 1, IsIRCX(source_p)))
	{
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, source_p->name, nick);
		return;
	}

	/* Built-in reservations are absolute; config RESVs respect ExemptResv. */
	if(is_builtin_resv(nick) ||
	   (!IsExemptResv(source_p) && find_nick_resv(nick)))
	{
		sendto_one(source_p, form_str(ERR_ERRONEUSNICKNAME),
		           me.name, source_p->name, nick);
		return;
	}

	if(op_dictionary_find(nd_dict, nick))
	{
		sendto_one(source_p, form_str(ERR_UNAVAILRESOURCE),
		           me.name, EmptyString(source_p->name) ? "*" : source_p->name,
		           nick);
		return;
	}

	struct Client *target_p = find_named_client(nick);
	if(target_p == NULL)
	{
		change_local_nick(client_p, source_p, nick, 1);
		return;
	}

	/* Client is merely changing case of its own nick. */
	if(target_p == source_p)
	{
		if(strcmp(target_p->name, nick))
			change_local_nick(client_p, source_p, nick, 1);
		return;
	}

	/* Displace an unregged ghost. */
	if(IsUnknown(target_p))
	{
		exit_client(NULL, target_p, &me, "Overridden");
		change_local_nick(client_p, source_p, nick, 1);
		return;
	}

	sendto_one(source_p, form_str(ERR_NICKNAMEINUSE),
	           me.name, source_p->name, nick);
}

/* ---------------------------------------------------------------------------
 * mc_nick — server-to-server nick change
 *   parv[1] = nickname
 *   parv[2] = TS when nick change
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
mc_nick(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;

	/* Always allow UTF-8 from remote; 0 = remote context. */
	if(!clean_nick(parv[1], 0, 1))
	{
		bad_nickname(client_p, parv[1]);
		return;
	}

	const time_t newts   = atol(parv[2]);
	struct Client *target_p = find_named_client(parv[1]);

	if(target_p == NULL)
	{
		change_remote_nick(client_p, source_p, newts, parv[1], 1);
	}
	else if(IsUnknown(target_p))
	{
		exit_client(NULL, target_p, &me, "Overridden");
		change_remote_nick(client_p, source_p, newts, parv[1], 1);
	}
	else if(target_p == source_p)
	{
		/* Case-change only. */
		if(strcmp(target_p->name, parv[1]))
			change_remote_nick(client_p, source_p, newts, parv[1], 1);
	}
	else
	{
		perform_nickchange_collides(source_p, client_p, target_p,
		                            parc, parv, newts, parv[1]);
	}
}

/* ---------------------------------------------------------------------------
 * ms_nick — reject legacy TS5 server introductions
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
ms_nick(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;
	(void)source_p;

	const char *nick   = parc > 1 ? parv[1] : "?";
	const char *server = parc > 7 ? parv[7] : "?";

	sendto_wallops_flags(UMODE_WALLOP, &me,
	                     "Link %s cancelled, TS5 nickname %s on %s introduced (old server?)",
	                     client_p->name, nick, server);
	sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
	              ":%s WALLOPS :Link %s cancelled, TS5 nickname %s on %s introduced (old server?)",
	              me.id, client_p->name, nick, server);
	ilog(L_SERVER,
	     "Link %s cancelled, TS5 nickname %s on %s introduced (old server?)",
	     client_p->name, nick, server);

	exit_client(client_p, client_p, &me, "TS5 nickname introduced");
}

/* ---------------------------------------------------------------------------
 * ms_uid — TS6 user introduction (without extended fields)
 *   parv[1] - nickname
 *   parv[2] - hops
 *   parv[3] - TS
 *   parv[4] - umodes
 *   parv[5] - username
 *   parv[6] - hostname
 *   parv[7] - IP
 *   parv[8] - UID
 *   parv[9] - gecos
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
ms_uid(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	(void)msgbuf_p;

	if(__builtin_expect(parc != 10, 0))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Dropping server %s due to (invalid) command 'UID' "
		                       "with %d arguments (expecting 10)",
		                       client_p->name, parc);
		ilog(L_SERVER, "Excess parameters (%d) for command 'UID' from %s.",
		     parc, client_p->name);
		char squitreason[120];
		snprintf(squitreason, sizeof(squitreason),
		         "Excess parameters (%d) to %s command, expecting %d",
		         parc, "UID", 10);
		exit_client(client_p, client_p, client_p, squitreason);
		return;
	}

	const time_t newts = atol(parv[3]);

	if(!clean_nick(parv[1], 0, 1))
	{
		bad_nickname(client_p, parv[1]);
		return;
	}

	if(!clean_uid(parv[8], source_p->id))
	{
		char squitreason[120];
		snprintf(squitreason, sizeof(squitreason),
		         "Invalid UID %s for nick %s on %s/%s",
		         parv[8], parv[1], source_p->name, source_p->id);
		exit_client(client_p, client_p, client_p, squitreason);
		return;
	}

	if(!clean_username(parv[5]) || !clean_host(parv[6]))
	{
		ServerStats.is_kill++;
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
		                       "Bad user@host: %s@%s From: %s(via %s)",
		                       parv[5], parv[6], source_p->name, client_p->name);
		sendto_one(client_p, ":%s KILL %s :%s (Bad user@host)",
		           me.id, parv[8], me.name);
		return;
	}

	if(strlen(parv[9]) > REALLEN)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Long realname from server %s for %s",
		                       source_p->name, parv[1]);
		char *s = LOCAL_COPY(parv[9]);
		s[REALLEN] = '\0';
		parv[9] = s;
	}

	struct Client *target_p = find_named_client(parv[1]);

	if(target_p == NULL)
	{
		register_client(client_p, source_p, parv[1], newts, parc, parv);
	}
	else if(IsUnknown(target_p))
	{
		exit_client(NULL, target_p, &me, "Overridden");
		register_client(client_p, source_p, parv[1], newts, parc, parv);
	}
	else
	{
		perform_nick_collides(source_p, client_p, target_p, parc, parv,
		                      newts, parv[1], parv[8]);
	}
}

/* ---------------------------------------------------------------------------
 * ms_euid — TS6 extended user introduction (with realhost, account)
 *   parv[1]  - nickname
 *   parv[2]  - hops
 *   parv[3]  - TS
 *   parv[4]  - umodes
 *   parv[5]  - username
 *   parv[6]  - hostname
 *   parv[7]  - IP
 *   parv[8]  - UID
 *   parv[9]  - realhost
 *   parv[10] - account
 *   parv[11] - gecos
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
ms_euid(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;

	if(__builtin_expect(parc != 12, 0))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Dropping server %s due to (invalid) command 'EUID' "
		                       "with %d arguments (expecting 12)",
		                       client_p->name, parc);
		ilog(L_SERVER, "Excess parameters (%d) for command 'EUID' from %s.",
		     parc, client_p->name);
		char squitreason[120];
		snprintf(squitreason, sizeof(squitreason),
		         "Excess parameters (%d) to %s command, expecting %d",
		         parc, "EUID", 12);
		exit_client(client_p, client_p, client_p, squitreason);
		return;
	}

	const time_t newts = atol(parv[3]);

	if(!clean_nick(parv[1], 0, 1))
	{
		bad_nickname(client_p, parv[1]);
		return;
	}

	if(!clean_uid(parv[8], source_p->id))
	{
		char squitreason[120];
		snprintf(squitreason, sizeof(squitreason),
		         "Invalid UID %s for nick %s on %s/%s",
		         parv[8], parv[1], source_p->name, source_p->id);
		exit_client(client_p, client_p, client_p, squitreason);
		return;
	}

	if(!clean_username(parv[5]) || !clean_host(parv[6]))
	{
		ServerStats.is_kill++;
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
		                       "Bad user@host: %s@%s From: %s(via %s)",
		                       parv[5], parv[6], source_p->name, client_p->name);
		sendto_one(client_p, ":%s KILL %s :%s (Bad user@host)",
		           me.id, parv[8], me.name);
		return;
	}

	if(strcmp(parv[9], "*") && !clean_host(parv[9]))
	{
		ServerStats.is_kill++;
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
		                       "Bad realhost: %s From: %s(via %s)",
		                       parv[9], source_p->name, client_p->name);
		sendto_one(client_p, ":%s KILL %s :%s (Bad user@host)",
		           me.id, parv[8], me.name);
		return;
	}

	if(strlen(parv[11]) > REALLEN)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Long realname from server %s for %s",
		                       source_p->name, parv[1]);
		char *s = LOCAL_COPY(parv[11]);
		s[REALLEN] = '\0';
		parv[11] = s;
	}

	struct Client *target_p = find_named_client(parv[1]);

	if(target_p == NULL)
	{
		register_client(client_p, source_p, parv[1], newts, parc, parv);
	}
	else if(IsUnknown(target_p))
	{
		exit_client(NULL, target_p, &me, "Overridden");
		register_client(client_p, source_p, parv[1], newts, parc, parv);
	}
	else
	{
		perform_nick_collides(source_p, client_p, target_p, parc, parv,
		                      newts, parv[1], parv[8]);
	}
}

/* ---------------------------------------------------------------------------
 * ms_save — resolve nick collision by renaming a user to their UID
 *   parv[1] - UID
 *   parv[2] - TS
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
ms_save(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;
	(void)parc;

	struct Client *target_p = find_id(parv[1]);
	if(target_p == NULL)
		return;

	if(!IsPerson(target_p))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Ignored SAVE message for non-person %s from %s",
		                       target_p->name, source_p->name);
	}
	else if(IsDigit(target_p->name[0]))
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
		                       "Ignored noop SAVE message for %s from %s",
		                       target_p->name, source_p->name);
	}
	else if(target_p->tsinfo == atol(parv[2]))
	{
		save_user(client_p, source_p, target_p);
	}
	else
	{
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Ignored SAVE message for %s from %s",
		                       target_p->name, source_p->name);
	}
}

/* ---------------------------------------------------------------------------
 * Validation helpers
 * --------------------------------------------------------------------------- */

static bool
clean_username(const char *restrict username)
{
	int len = 0;
	for(; *username; username++)
	{
		if(!IsUserChar(*username))
			return false;
		len++;
	}
	return len <= USERLEN;
}

static bool
clean_host(const char *restrict host)
{
	int len = 0;
	for(; *host; host++)
	{
		if(!IsHostChar(*host))
			return false;
		len++;
	}
	return len <= HOSTLEN;
}

static bool
clean_uid(const char *restrict uid, const char *restrict sid)
{
	const size_t sidlen = strlen(sid);
	if(strncmp(uid, sid, sidlen) != 0)
		return false;

	/* Validate the suffix: exactly (IDLEN - 1 - sidlen) IsIdChar characters. */
	int len = 0;
	for(const char *p = uid + sidlen; *p; p++)
	{
		if(!IsIdChar(*p))
			return false;
		len++;
	}
	return len == (int)(IDLEN - 1 - sidlen);
}

/* ---------------------------------------------------------------------------
 * set_initial_nick — assign the first nick to a pre-registration client
 * --------------------------------------------------------------------------- */

static void
set_initial_nick(struct Client *client_p, struct Client *source_p, char *nick)
{
	source_p->tsinfo = op_current_time();

	if(source_p->name[0])
		del_from_client_hash(source_p->name, source_p);

	op_strlcpy(source_p->name, nick, sizeof(source_p->name));
	add_to_client_hash(nick, source_p);

	char note[NICKLEN + 10];
	snprintf(note, sizeof(note), "Nick: %s", nick);
	op_note(client_p->localClient->F, note);

	if(source_p->flags & FLAGS_SENTUSER)
		register_local_user(client_p, source_p);
}

/* ---------------------------------------------------------------------------
 * change_local_nick — execute a local nick change with all side-effects
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
change_local_nick(struct Client *client_p, struct Client *source_p,
                  char *nick, int dosend)
{
	if(dosend)
	{
		struct Channel *chptr = find_bannickchange_channel(source_p);
		if(chptr != NULL)
		{
			sendto_one_numeric(source_p, ERR_BANNICKCHANGE,
			                   form_str(ERR_BANNICKCHANGE),
			                   nick, chptr->chname);
			return;
		}

		const time_t now = op_current_time();
		if((source_p->localClient->last_nick_change + ConfigFileEntry.max_nick_time) < now)
			source_p->localClient->number_of_nick_changes = 0;

		source_p->localClient->last_nick_change = now;
		source_p->localClient->number_of_nick_changes++;

		if(ConfigFileEntry.anti_nick_flood && !IsOperGeneral(source_p) &&
		   source_p->localClient->number_of_nick_changes > ConfigFileEntry.max_nick_changes)
		{
			sendto_one(source_p, form_str(ERR_NICKTOOFAST),
			           me.name, source_p->name, source_p->name,
			           nick, ConfigFileEntry.max_nick_time);
			return;
		}
	}

	const int samenick = (irccmp(source_p->name, nick) == 0);

	if(!samenick)
	{
		/* Force TS to increase monotonically. */
		const time_t now = op_current_time();
		source_p->tsinfo = (source_p->tsinfo >= now) ? source_p->tsinfo + 1 : now;
		monitor_signoff(source_p);
		if(source_p->user)
			invalidate_bancache_user(source_p);
	}

	hook_cdata hook_info;
	hook_info.client = source_p;
	hook_info.arg1   = source_p->name;
	hook_info.arg2   = nick;
	call_hook(h_local_nick_change, &hook_info);

	sendto_realops_snomask(SNO_NCHANGE, L_ALL,
	                       "Nick change: From %s to %s [%s@%s]",
	                       source_p->name, nick,
	                       source_p->username, source_p->host);

	sendto_common_channels_local(source_p, NOCAPS, NOCAPS,
	                             ":%s!%s@%s NICK :%s",
	                             source_p->name, source_p->username,
	                             source_p->host, nick);

	if(source_p->user)
	{
		whowas_add_history(source_p, 1);
		if(dosend)
		{
			sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
			              ":%s NICK %s :%ld",
			              use_id(source_p), nick, (long)source_p->tsinfo);
		}
	}

	del_from_client_hash(source_p->name, source_p);
	op_strlcpy(source_p->name, nick, sizeof(source_p->name));
	add_to_client_hash(nick, source_p);

	if(!samenick)
		monitor_signon(source_p);

	/*
	 * Remove source_p from every other client's allow list that referenced
	 * the old nick.  We intentionally do NOT clear source_p's own allow list.
	 */
	op_dlink_node *ptr, *next_ptr;
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, source_p->on_allow_list.head)
	{
		struct Client *target_p = ptr->data;
		op_dlinkFindDestroy(source_p, &target_p->localClient->allow_list);
		op_dlinkDestroy(ptr, &source_p->on_allow_list);
	}

	char note[NICKLEN + 10];
	snprintf(note, sizeof(note), "Nick: %s", nick);
	op_note(client_p->localClient->F, note);
}

/* ---------------------------------------------------------------------------
 * change_remote_nick — propagate a remote nick change
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
change_remote_nick(struct Client *client_p, struct Client *source_p,
                   time_t newts, const char *nick, int dosend)
{
	const int samenick = (irccmp(source_p->name, nick) == 0);

	if(!samenick)
	{
		source_p->tsinfo = newts ? newts : op_current_time();
		monitor_signoff(source_p);
	}

	hook_cdata hook_info;
	hook_info.client = source_p;
	hook_info.arg1   = source_p->name;
	hook_info.arg2   = nick;
	call_hook(h_remote_nick_change, &hook_info);

	sendto_common_channels_local(source_p, NOCAPS, NOCAPS,
	                             ":%s!%s@%s NICK :%s",
	                             source_p->name, source_p->username,
	                             source_p->host, nick);

	if(source_p->user)
	{
		whowas_add_history(source_p, 1);
		if(dosend)
		{
			sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
			              ":%s NICK %s :%ld",
			              use_id(source_p), nick, (long)source_p->tsinfo);
		}
	}

	del_from_client_hash(source_p->name, source_p);

	/* Invalidate nick delay when a remote client claims the nick. */
	struct nd_entry *nd = op_dictionary_retrieve(nd_dict, nick);
	if(nd != NULL)
		free_nd_entry(nd);

	op_strlcpy(source_p->name, nick, sizeof(source_p->name));
	add_to_client_hash(nick, source_p);

	if(!samenick)
		monitor_signon(source_p);

	del_all_accepts(source_p);
}

/* ---------------------------------------------------------------------------
 * perform_nick_collides — resolve a collision on introduction of a new client
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
perform_nick_collides(struct Client *source_p, struct Client *client_p,
                      struct Client *target_p, int parc, const char *parv[],
                      time_t newts, const char *nick, const char *uid)
{
	const int use_save = ConfigFileEntry.collision_fnc &&
	                     can_save(target_p) &&
	                     uid != NULL &&
	                     can_save(source_p);
	const char *const action = use_save ? "saved" : "killed";

	/* No TS, or equal TS: kill/save both sides. */
	if(!newts || !target_p->tsinfo || (newts == target_p->tsinfo))
	{
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick collision on %s(%s <- %s)(both %s)",
		                       target_p->name, target_p->from->name,
		                       client_p->name, action);

		if(use_save)
		{
			save_user(&me, &me, target_p);
			ServerStats.is_save++;
			sendto_one(client_p, ":%s SAVE %s %ld",
			           me.id, uid, (long)newts);
			register_client(client_p, source_p, uid, SAVE_NICKTS, parc, parv);
		}
		else
		{
			sendto_one_numeric(target_p, ERR_NICKCOLLISION,
			                   form_str(ERR_NICKCOLLISION), target_p->name);

			if(uid)
				sendto_one(client_p,
				           ":%s KILL %s :%s (Nick collision (new))",
				           me.id, uid, me.name);

			kill_client_serv_butone(NULL, target_p,
			                        "%s (Nick collision (new))", me.name);
			ServerStats.is_kill++;
			target_p->flags |= FLAGS_KILLED;
			exit_client(client_p, target_p, &me, "Nick collision (new)");
		}
		return;
	}

	/* Timestamps differ. */
	const int sameuser = (target_p->user) &&
	                     !irccmp(target_p->username, parv[5]) &&
	                     !irccmp(target_p->host, parv[6]);

	if((sameuser && newts < target_p->tsinfo) ||
	   (!sameuser && newts > target_p->tsinfo))
	{
		/* The incoming client is the loser — reject it. */
		if(use_save)
		{
			sendto_one(client_p, ":%s SAVE %s %ld",
			           me.id, uid, (long)newts);
			register_client(client_p, source_p, uid, SAVE_NICKTS, parc, parv);
		}
		else if(uid)
		{
			sendto_one(client_p,
			           ":%s KILL %s :%s (Nick collision (new))",
			           me.id, uid, me.name);
		}
		return;
	}

	/* The existing client is the loser. */
	if(sameuser)
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick collision on %s(%s <- %s)(older %s)",
		                       target_p->name, target_p->from->name,
		                       client_p->name, action);
	else
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick collision on %s(%s <- %s)(newer %s)",
		                       target_p->name, target_p->from->name,
		                       client_p->name, action);

	if(use_save)
	{
		ServerStats.is_save++;
		save_user(&me, &me, target_p);
	}
	else
	{
		ServerStats.is_kill++;
		sendto_one_numeric(target_p, ERR_NICKCOLLISION,
		                   form_str(ERR_NICKCOLLISION), target_p->name);
		kill_client_serv_butone(client_p, target_p,
		                        "%s (Nick collision (new))", me.name);
		target_p->flags |= FLAGS_KILLED;
		(void)exit_client(client_p, target_p, &me, "Nick collision");
	}

	register_client(client_p, source_p, nick, newts, parc, parv);
}

/* ---------------------------------------------------------------------------
 * perform_nickchange_collides — resolve collision on a remote nick change
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
perform_nickchange_collides(struct Client *source_p, struct Client *client_p,
                            struct Client *target_p, int parc,
                            const char *parv[], time_t newts, const char *nick)
{
	const int use_save = ConfigFileEntry.collision_fnc &&
	                     can_save(target_p) &&
	                     can_save(source_p);
	const char *const action = use_save ? "saved" : "killed";

	/* No TS, equal TS, or source has no user struct: kill/save both. */
	if(!newts || !target_p->tsinfo || (newts == target_p->tsinfo) || !source_p->user)
	{
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick change collision from %s to %s(%s <- %s)(both %s)",
		                       source_p->name, target_p->name,
		                       target_p->from->name, client_p->name, action);

		if(use_save)
		{
			ServerStats.is_save += 2;
			save_user(&me, &me, target_p);
			sendto_one(client_p, ":%s SAVE %s %ld",
			           me.id, source_p->id, (long)newts);
			if(!IsDigit(source_p->name[0]))
				change_remote_nick(client_p, source_p,
				                   SAVE_NICKTS, source_p->id, 1);
		}
		else
		{
			ServerStats.is_kill++;
			sendto_one_numeric(target_p, ERR_NICKCOLLISION,
			                   form_str(ERR_NICKCOLLISION), target_p->name);
			kill_client_serv_butone(NULL, source_p,
			                        "%s (Nick change collision)", me.name);
			ServerStats.is_kill++;
			kill_client_serv_butone(NULL, target_p,
			                        "%s (Nick change collision)", me.name);
			target_p->flags |= FLAGS_KILLED;
			exit_client(NULL, target_p, &me, "Nick collision(new)");
			source_p->flags |= FLAGS_KILLED;
			exit_client(client_p, source_p, &me, "Nick collision(old)");
		}
		return;
	}

	const int sameuser = !irccmp(target_p->username, source_p->username) &&
	                     !irccmp(target_p->host, source_p->host);

	if((sameuser && newts < target_p->tsinfo) ||
	   (!sameuser && newts > target_p->tsinfo))
	{
		/* The nick-changing client (source_p) loses. */
		if(sameuser)
			sendto_realops_snomask(SNO_SKILL, L_ALL,
			                       "Nick change collision from %s to %s(%s <- %s)(older %s)",
			                       source_p->name, target_p->name,
			                       target_p->from->name, client_p->name, action);
		else
			sendto_realops_snomask(SNO_SKILL, L_ALL,
			                       "Nick change collision from %s to %s(%s <- %s)(newer %s)",
			                       source_p->name, target_p->name,
			                       target_p->from->name, client_p->name, action);

		if(use_save)
		{
			ServerStats.is_save++;
			/*
			 * Cannot broadcast SAVE because the nick change has happened at
			 * client_p but not in other directions. -- jilles
			 */
			sendto_one(client_p, ":%s SAVE %s %ld",
			           me.id, source_p->id, (long)newts);
			if(!IsDigit(source_p->name[0]))
				change_remote_nick(client_p, source_p,
				                   SAVE_NICKTS, source_p->id, 1);
		}
		else
		{
			ServerStats.is_kill++;
			sendto_one_numeric(source_p, ERR_NICKCOLLISION,
			                   form_str(ERR_NICKCOLLISION), source_p->name);
			kill_client_serv_butone(client_p, source_p,
			                        "%s (Nick change collision)", me.name);
			source_p->flags |= FLAGS_KILLED;
			exit_client(client_p, source_p, &me,
			            sameuser ? "Nick collision(old)" : "Nick collision(new)");
		}
		return;
	}

	/* The existing client (target_p) loses. */
	if(sameuser)
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick collision on %s(%s <- %s)(older %s)",
		                       target_p->name, target_p->from->name,
		                       client_p->name, action);
	else
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Nick collision on %s(%s <- %s)(newer %s)",
		                       target_p->name, target_p->from->name,
		                       client_p->name, action);

	if(use_save)
	{
		ServerStats.is_save++;
		save_user(&me, &me, target_p);
	}
	else
	{
		sendto_one_numeric(target_p, ERR_NICKCOLLISION,
		                   form_str(ERR_NICKCOLLISION), target_p->name);
		kill_client_serv_butone(client_p, target_p,
		                        "%s (Nick collision)", me.name);
		ServerStats.is_kill++;
		target_p->flags |= FLAGS_KILLED;
		(void)exit_client(client_p, target_p, &me, "Nick collision");
	}

	change_remote_nick(client_p, source_p, newts, nick, 1);
}

/* ---------------------------------------------------------------------------
 * register_client — add a new remote user to the network state
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
register_client(struct Client *client_p, struct Client *server,
                const char *nick, time_t newts, int parc, const char *parv[])
{
	struct Client *source_p = make_client(client_p);
	struct User   *user     = make_user(source_p);
	op_dlinkAddTail(source_p, &source_p->node, &global_client_list);

	source_p->hopcount = atoi(parv[2]);
	source_p->tsinfo   = newts;

	op_strlcpy(source_p->name,     nick,    sizeof(source_p->name));
	op_strlcpy(source_p->username, parv[5], sizeof(source_p->username));
	op_strlcpy(source_p->host,     parv[6], sizeof(source_p->host));
	op_strlcpy(source_p->orighost, source_p->host, sizeof(source_p->orighost));

	if(parc == 12)
	{
		/* EUID — has realhost, account, gecos in parv[9..11] */
		op_strlcpy(source_p->info,     parv[11], sizeof(source_p->info));
		op_strlcpy(source_p->sockhost, parv[7],  sizeof(source_p->sockhost));
		op_strlcpy(source_p->id,       parv[8],  sizeof(source_p->id));
		add_to_id_hash(source_p->id, source_p);

		if(strcmp(parv[9], "*") != 0)
		{
			op_strlcpy(source_p->orighost, parv[9], sizeof(source_p->orighost));
			if(irccmp(source_p->host, source_p->orighost))
				SetDynSpoof(source_p);
		}
		if(strcmp(parv[10], "*") != 0)
			op_strlcpy(source_p->user->suser, parv[10],
			           sizeof(source_p->user->suser));
	}
	else if(parc == 10)
	{
		/* UID — gecos in parv[9] */
		op_strlcpy(source_p->info,     parv[9], sizeof(source_p->info));
		op_strlcpy(source_p->sockhost, parv[7], sizeof(source_p->sockhost));
		op_strlcpy(source_p->id,       parv[8], sizeof(source_p->id));
		add_to_id_hash(source_p->id, source_p);
	}
	else
	{
		s_assert(0);
	}

	/* Consume any nick-delay entry for this nick. */
	struct nd_entry *nd = op_dictionary_retrieve(nd_dict, nick);
	if(nd != NULL)
		free_nd_entry(nd);

	add_to_client_hash(nick, source_p);
	add_to_hostname_hash(source_p->orighost, source_p);
	monitor_signon(source_p);

	/* Apply umodes from parv[4] (skip the leading '+') */
	for(const char *m = &parv[4][1]; *m; m++)
	{
		int flag = user_modes[(unsigned char)*m];

		if(flag & UMODE_SERVICE)
		{
			int hit = 0;
			op_dlink_node *ptr;
			OP_DLINK_FOREACH(ptr, service_list.head)
			{
				if(!irccmp((const char *)ptr->data, server->name))
				{
					hit++;
					break;
				}
			}
			if(!hit)
				continue;
		}

		if(!(source_p->umodes & UMODE_INVISIBLE) && (flag & UMODE_INVISIBLE))
			Count.invisi++;
		if(!(source_p->umodes & UMODE_OPER) && (flag & UMODE_OPER))
			Count.oper++;

		source_p->umodes |= flag;
	}

	if(IsOper(source_p) && !IsService(source_p))
		op_dlinkAddAlloc(source_p, &oper_list);

	SetRemoteClient(source_p);

	if(++Count.total > Count.max_tot)
		Count.max_tot = Count.total;

	source_p->servptr = server;
	op_dlinkAdd(source_p, &source_p->lnode, &source_p->servptr->serv->users);

	call_hook(h_new_remote_user, source_p);

	introduce_client(client_p, source_p, user, nick, parc == 12);
}

/* ---------------------------------------------------------------------------
 * can_save — check whether a client (or its path) supports CAP_SAVE
 * --------------------------------------------------------------------------- */

static bool
can_save(struct Client *target_p)
{
	if(MyClient(target_p))
		return true;
	if(!has_id(target_p))
		return false;

	struct Client *serv_p = IsServer(target_p) ? target_p : target_p->servptr;
	while(serv_p != NULL && serv_p != &me)
	{
		if(!(serv_p->serv->caps & CAP_SAVE))
			return false;
		serv_p = serv_p->servptr;
	}
	return serv_p == &me;
}

/* ---------------------------------------------------------------------------
 * save_user — rename a user to their UID to resolve a nick collision
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
save_user(struct Client *client_p, struct Client *source_p,
          struct Client *target_p)
{
	if(!MyConnect(target_p) &&
	   (!has_id(target_p) || !IsCapable(target_p->from, CAP_SAVE)))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		                       "Killed %s!%s@%s for nick collision detected by %s "
		                       "(%s does not support SAVE)",
		                       target_p->name, target_p->username,
		                       target_p->host, source_p->name,
		                       target_p->from->name);
		kill_client_serv_butone(NULL, target_p,
		                        "%s (Nick collision (no SAVE support))", me.name);
		ServerStats.is_kill++;
		target_p->flags |= FLAGS_KILLED;
		(void)exit_client(NULL, target_p, &me, "Nick collision (no SAVE support)");
		return;
	}

	sendto_server(client_p, NULL, CAP_SAVE | CAP_TS6, NOCAPS,
	              ":%s SAVE %s %ld",
	              source_p->id, target_p->id, (long)target_p->tsinfo);
	sendto_server(client_p, NULL, CAP_TS6, CAP_SAVE,
	              ":%s NICK %s :%ld",
	              target_p->id, target_p->id, (long)SAVE_NICKTS);

	if(!IsMe(client_p))
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		                       "Received SAVE message for %s from %s",
		                       target_p->name, source_p->name);

	if(MyClient(target_p))
	{
		sendto_one_numeric(target_p, RPL_SAVENICK,
		                   form_str(RPL_SAVENICK), target_p->id);
		change_local_nick(target_p, target_p, target_p->id, 0);
		target_p->tsinfo = SAVE_NICKTS;
	}
	else
	{
		change_remote_nick(target_p, target_p, SAVE_NICKTS, target_p->id, 0);
	}
}

/* ---------------------------------------------------------------------------
 * bad_nickname — squit a server that introduced a malformed nick
 * --------------------------------------------------------------------------- */

static void __attribute__((cold))
bad_nickname(struct Client *client_p, const char *nick)
{
	sendto_wallops_flags(UMODE_WALLOP, &me,
	                     "Squitting %s because of bad nickname %s (NICKLEN mismatch?)",
	                     client_p->name, nick);
	sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
	              ":%s WALLOPS :Squitting %s because of bad nickname %s (NICKLEN mismatch?)",
	              me.id, client_p->name, nick);
	ilog(L_SERVER,
	     "Link %s cancelled, bad nickname %s sent (NICKLEN mismatch?)",
	     client_p->name, nick);

	char squitreason[100];
	snprintf(squitreason, sizeof(squitreason),
	         "Bad nickname introduced [%s]", nick);
	exit_client(client_p, client_p, &me, squitreason);
}
