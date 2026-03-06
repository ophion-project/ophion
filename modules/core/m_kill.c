/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_kill.c: Kills a user.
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
 *  $Id: m_kill.c 2755 2006-11-10 19:08:03Z jilles $
 */

#include "stdinc.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "numeric.h"
#include "logger.h"
#include "s_serv.h"
#include "s_conf.h"
#include "s_user.h"
#include "send.h"
#include "whowas.h"
#include "match.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_newconf.h"

static const char kill_desc[] = "Provides the KILL command to remove a user from the network";

static int h_can_kill;
static char buf[BUFSIZE];

static void ms_kill(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_kill(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void relay_kill(struct Client *, struct Client *, struct Client *,
                       const char *, const char *);

struct Message kill_msgtab = {
	"KILL", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, {ms_kill, 2}, {ms_kill, 2}, mg_ignore, {mo_kill, 2}}
};

mapi_clist_av1 kill_clist[] = { &kill_msgtab, NULL };

mapi_hlist_av1 kill_hlist[] = {
	{ "can_kill", &h_can_kill },
	{ NULL, NULL },
};

DECLARE_MODULE_AV2(kill, NULL, NULL, kill_clist, kill_hlist, NULL, NULL, NULL, kill_desc);

/*
 * mo_kill
 *      parv[1] = kill victim
 *      parv[2] = kill path / reason
 */
static void
mo_kill(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
        struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *const user = parv[1];

	if (__builtin_expect(!IsOperLocalKill(source_p), 0)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "local_kill");
		return;
	}

	const char *reason;
	if (!EmptyString(parv[2])) {
		char *s = LOCAL_COPY(parv[2]);
		if (strlen(s) > (size_t)KILLLEN)
			s[KILLLEN] = '\0';
		reason = s;
	} else {
		reason = "<No reason given>";
	}

	struct Client *target_p = find_named_person(user);
	if (target_p == NULL) {
		/*
		 * If the user recently changed nick, automatically rewrite
		 * the KILL to the new nickname to keep servers in sync.
		 */
		target_p = whowas_get_history(user, (long)KILLCHASETIMELIMIT);
		if (target_p == NULL) {
			if (strchr(user, '.'))
				sendto_one_numeric(source_p, ERR_CANTKILLSERVER,
				                   form_str(ERR_CANTKILLSERVER));
			else
				sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				                   form_str(ERR_NOSUCHNICK), user);
			return;
		}
		sendto_one_notice(source_p, ":KILL changed from %s to %s",
		                  user, target_p->name);
	}

	if (!MyConnect(target_p) && !IsOperGlobalKill(source_p)) {
		sendto_one_notice(source_p,
		    ":Nick %s is not on your server "
		    "and you do not have the global_kill flag",
		    target_p->name);
		return;
	}

	/* Give modules a last chance to block the kill. */
	hook_data_client_approval moduledata = {
		.client   = source_p,
		.target   = target_p,
		.approved = 1,
	};
	call_hook(h_can_kill, &moduledata);
	if (moduledata.approved == 0)
		return;

	/* Anonymous kill: oper with +K (anonkill) is shown as SYSTEM. */
	const char *const killname =
		(user_modes['K'] && (source_p->umodes & user_modes['K']))
		? "SYSTEM" : source_p->name;

	if (MyConnect(target_p))
		sendto_one(target_p, ":%s KILL %s :%s",
		           killname, target_p->name, reason);

	const char *const target_name = target_p->name;
	const char *const target_user = target_p->username;
	const char *const target_host = target_p->orighost;
	const char *const target_serv = target_p->servptr->name;

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	    "Received KILL message for %s!%s@%s. From %s Path: %s (%s)",
	    target_name, target_user, target_host,
	    source_p->name, me.name, reason);

	ilog(L_KILL, "%c %s %s!%s@%s %s %s",
	     MyConnect(target_p) ? 'L' : 'G', get_oper_name(source_p),
	     target_name, target_user, target_p->host, target_serv, reason);

	if (!MyConnect(target_p)) {
		relay_kill(client_p, source_p, target_p, client_p->name, reason);
		/* FLAGS_KILLED suppresses the redundant QUIT on exit. */
		target_p->flags |= FLAGS_KILLED;
	}

	snprintf(buf, sizeof(buf), "Killed (%s (%s))", killname, reason);
	exit_client(client_p, target_p, source_p, buf);
}

/*
 * ms_kill
 *      parv[1] = kill victim (nick or UID)
 *      parv[2] = kill path and reason
 */
static void __attribute__((hot))
ms_kill(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
        struct Client *restrict source_p, int parc, const char *parv[])
{
	*buf = '\0';

	const char *const user = parv[1];
	const char *reason;
	const char *path;

	if (EmptyString(parv[2])) {
		reason = "<No reason given>";
		/* hyb6 encodes the killer nick in the path field. */
		path = source_p->name;
	} else {
		char *s = LOCAL_COPY(parv[2]);
		char *t = strchr(s, ' ');
		if (t != NULL) {
			*t++ = '\0';
			reason = t;
		} else {
			reason = "<No reason given>";
		}
		path = s;
	}

	struct Client *target_p = find_person(user);
	if (target_p == NULL) {
		/*
		 * UIDs cannot be looked up via whowas; fall through to
		 * ERR_NOSUCHNICK with a wildcard target indicator.
		 */
		if (IsDigit(*user) ||
		    (target_p = whowas_get_history(user, (long)KILLCHASETIMELIMIT)) == NULL) {
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
			                   form_str(ERR_NOSUCHNICK),
			                   IsDigit(*user) ? "*" : user);
			return;
		}
		sendto_one_notice(source_p, ":KILL changed from %s to %s",
		                  user, target_p->name);
	}

	if (__builtin_expect(IsServer(target_p) || IsMe(target_p), 0)) {
		sendto_one_numeric(source_p, ERR_CANTKILLSERVER,
		                   form_str(ERR_CANTKILLSERVER));
		return;
	}

	/* Anonymous kill: oper with +K is shown as SYSTEM. */
	const char *const killname =
		(IsOper(source_p) && user_modes['K'] &&
		 (source_p->umodes & user_modes['K']))
		? "SYSTEM" : source_p->name;

	if (MyConnect(target_p)) {
		if (IsServer(source_p))
			sendto_one(target_p, ":%s KILL %s :%s",
			           source_p->name, target_p->name, reason);
		else
			sendto_one(target_p, ":%s KILL %s :%s",
			           killname, target_p->name, reason);
	}

	const char *const target_name = target_p->name;
	const char *const target_user = target_p->username;
	const char *const target_host = target_p->host;
	const char *const target_orig = target_p->orighost;
	const char *const target_serv = target_p->servptr->name;

	if (IsOper(source_p)) {
		sendto_realops_snomask(
		    IsService(source_p) ? SNO_SKILL : SNO_GENERAL, L_ALL,
		    "Received KILL message for %s!%s@%s. From %s Path: %s!%s!%s!%s %s",
		    target_name, target_user, target_orig,
		    source_p->name, source_p->servptr->name,
		    source_p->host, source_p->username, source_p->name,
		    reason);

		ilog(L_KILL, "%c %s %s!%s@%s %s %s",
		     MyConnect(target_p) ? 'O' : 'R', get_oper_name(source_p),
		     target_name, target_user, target_host, target_serv, reason);
	} else {
		sendto_realops_snomask(SNO_SKILL, L_ALL,
		    "Received KILL message for %s!%s@%s. From %s %s",
		    target_name, target_user, target_orig,
		    source_p->name, reason);

		ilog(L_KILL, "S %s %s!%s@%s %s %s",
		     source_p->name, target_name, target_user,
		     target_host, target_serv, reason);
	}

	relay_kill(client_p, source_p, target_p, path, reason);

	/* FLAGS_KILLED suppresses the redundant QUIT on exit. */
	target_p->flags |= FLAGS_KILLED;

	snprintf(buf, sizeof(buf), "Killed (%s %s)", killname, reason);
	exit_client(client_p, target_p, source_p, buf);
}

static void __attribute__((hot))
relay_kill(struct Client *restrict one, struct Client *restrict source_p,
           struct Client *restrict target_p,
           const char *restrict inpath, const char *restrict reason)
{
	char buffer[BUFSIZE];

	if (MyClient(source_p))
		snprintf(buffer, sizeof(buffer),
		         "%s!%s!%s!%s (%s)",
		         me.name, source_p->host,
		         source_p->username, source_p->name, reason);
	else
		snprintf(buffer, sizeof(buffer), "%s %s", inpath, reason);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, serv_list.head) {
		struct Client *const client_p = ptr->data;
		if (__builtin_expect(client_p == NULL || client_p == one, 0))
			continue;
		sendto_one(client_p, ":%s KILL %s :%s",
		           get_id(source_p, client_p),
		           get_id(target_p, client_p), buffer);
	}
}
