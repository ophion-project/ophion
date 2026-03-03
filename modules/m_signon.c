/*
 * ophion: an advanced internet relay chat daemon.
 * m_signon.c: SVSLOGIN/SIGNON services account sign-in/sign-out facility.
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

#include "stdinc.h"
#include "send.h"
#include "channel.h"
#include "client.h"
#include "defaults.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "hash.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "whowas.h"
#include "monitor.h"
#include "s_stats.h"
#include "snomask.h"
#include "match.h"
#include "s_user.h"

static const char signon_desc[] =
	"Provides SVSLOGIN and SIGNON for services account sign-in/sign-out";

static void me_svslogin(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_signon(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void send_signon(struct Client *, struct Client *, const char *, const char *,
	const char *, unsigned int, const char *);

struct Message svslogin_msgtab = {
	"SVSLOGIN", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_svslogin, 6}, mg_ignore}
};
struct Message signon_msgtab = {
	"SIGNON", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_signon, 6}, mg_ignore, mg_ignore, mg_ignore}
};

mapi_clist_av1 signon_clist[] = { &svslogin_msgtab, &signon_msgtab, NULL };

DECLARE_MODULE_AV2(signon, NULL, NULL, signon_clist, NULL, NULL, NULL, NULL, signon_desc);

#define SIGNON_NICK_VALID	0x1
#define SIGNON_USER_VALID	0x2
#define SIGNON_HOST_VALID	0x4

static bool
clean_username(const char *username)
{
	int len = 0;

	for (; *username; username++)
	{
		len++;
		if (!IsUserChar(*username))
			return false;
	}

	return len <= USERLEN;
}

static bool
clean_host(const char *host)
{
	int len = 0;

	for (; *host; host++)
	{
		len++;
		if (!IsHostChar(*host))
			return false;
	}

	return len <= HOSTLEN;
}

/*
 * me_svslogin
 *      parv[1] = target client UID
 *      parv[2] = new nick (* = keep current)
 *      parv[3] = new username (* = keep current)
 *      parv[4] = new host (* = keep current)
 *      parv[5] = account name ("0" = logout, "*" = keep current)
 *
 * Applies a services-forced nick/user/host/account change to a local or
 * pre-registered client.  Only accepted from service servers.
 */
static void
me_svslogin(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p, *exist_p;
	char nick[NICKLEN + 1], login[NICKLEN + 1];
	char user[USERLEN + 1], host[HOSTLEN + 1];
	int valid = 0;

	if (!(source_p->flags & FLAGS_SERVICE))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Non-service server %s attempting to execute services-only command SVSLOGIN",
			source_p->name);
		return;
	}

	target_p = find_client(parv[1]);
	if (target_p == NULL)
		return;

	if (!MyClient(target_p) && !IsUnknown(target_p))
		return;

	if (clean_nick(parv[2], 0, 1))
	{
		op_strlcpy(nick, parv[2], NICKLEN + 1);
		valid |= SIGNON_NICK_VALID;
	}
	else if (*target_p->name)
		op_strlcpy(nick, target_p->name, NICKLEN + 1);
	else
		op_strlcpy(nick, "*", NICKLEN + 1);

	if (clean_username(parv[3]))
	{
		op_strlcpy(user, parv[3], USERLEN + 1);
		valid |= SIGNON_USER_VALID;
	}
	else
		op_strlcpy(user, target_p->username, USERLEN + 1);

	if (clean_host(parv[4]))
	{
		op_strlcpy(host, parv[4], HOSTLEN + 1);
		valid |= SIGNON_HOST_VALID;
	}
	else
		op_strlcpy(host, target_p->host, HOSTLEN + 1);

	if (*parv[5] == '*')
	{
		if (target_p->user)
			op_strlcpy(login, target_p->user->suser, NICKLEN + 1);
		else
			login[0] = '\0';
	}
	else if (!strcmp(parv[5], "0"))
		login[0] = '\0';
	else
		op_strlcpy(login, parv[5], NICKLEN + 1);

	if (*login && !clean_nick(login, 0, 0))
		return;

	exist_p = find_person(nick);
	if (exist_p != NULL && exist_p != target_p)
	{
		char killbuf[BUFSIZE];

		if (MyClient(exist_p))
			sendto_one(exist_p, ":%s KILL %s :(Nickname regained by services)",
				me.name, exist_p->name);

		exist_p->flags |= FLAGS_KILLED;
		kill_client_serv_butone(NULL, exist_p,
			"%s (Nickname regained by services)", me.name);
		sendto_realops_snomask(SNO_SKILL, L_ALL,
			"Nick collision due to SVSLOGIN on %s", nick);

		snprintf(killbuf, sizeof(killbuf),
			"Killed (%s (Nickname regained by services))", me.name);
		exit_client(NULL, exist_p, &me, killbuf);
	}
	else
	{
		exist_p = find_client(nick);
		if (exist_p != NULL && IsUnknown(exist_p) && exist_p != target_p)
			exit_client(NULL, exist_p, &me, "Overridden");
	}

	if (*login)
	{
		const char *display = login;
		while (IsDigit(*display))
			display++;
		if (*display == '\0')
			display = login;

		sendto_one(target_p, form_str(RPL_LOGGEDIN),
			me.name,
			EmptyString(target_p->name) ? "*" : target_p->name,
			nick, user, host, display, display);
	}
	else
		sendto_one(target_p, form_str(RPL_LOGGEDOUT),
			me.name,
			EmptyString(target_p->name) ? "*" : target_p->name,
			nick, user, host);

	if (IsUnknown(target_p))
	{
		struct User *uptr = make_user(target_p);

		if (valid & SIGNON_NICK_VALID)
			op_strlcpy(target_p->preClient->spoofnick, nick,
				sizeof(target_p->preClient->spoofnick));

		if (valid & SIGNON_USER_VALID)
			op_strlcpy(target_p->preClient->spoofuser, user,
				sizeof(target_p->preClient->spoofuser));

		if (valid & SIGNON_HOST_VALID)
			op_strlcpy(target_p->preClient->spoofhost, host,
				sizeof(target_p->preClient->spoofhost));

		op_strlcpy(uptr->suser, login, NICKLEN + 1);
	}
	else
	{
		char note[NAMELEN + 10];

		send_signon(NULL, target_p, nick, user, host,
			op_current_time(), login);

		snprintf(note, sizeof(note), "Nick: %s", target_p->name);
		op_note(target_p->localClient->F, note);
	}
}

/*
 * ms_signon
 *      parv[1] = new nick
 *      parv[2] = new username
 *      parv[3] = new host
 *      parv[4] = new TS
 *      parv[5] = account name ("0" = logout, "*" = no change)
 *
 * Server-to-server nick/user/host change propagation for services sign-on.
 * Applies standard nick-collision resolution before performing the rename.
 */
static void
ms_signon(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;
	int newts, sameuser;
	char login[NICKLEN + 1];

	if (!clean_nick(parv[1], 0, 1))
	{
		ServerStats.is_kill++;
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Bad Nick from SIGNON: %s From: %s(via %s)",
			parv[1], source_p->servptr->name, client_p->name);

		if (!has_id(source_p))
			sendto_one(client_p, ":%s KILL %s :%s (Bad nickname from SIGNON)",
				get_id(&me, client_p), parv[1], me.name);

		kill_client_serv_butone(client_p, source_p,
			"%s (Bad nickname from SIGNON)", me.name);
		source_p->flags |= FLAGS_KILLED;
		exit_client(NULL, source_p, &me, "Bad nickname from SIGNON");
		return;
	}

	if (!clean_username(parv[2]) || !clean_host(parv[3]))
	{
		ServerStats.is_kill++;
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Bad user@host from SIGNON: %s@%s From: %s(via %s)",
			parv[2], parv[3], source_p->servptr->name, client_p->name);

		if (!has_id(source_p))
			sendto_one(client_p, ":%s KILL %s :%s (Bad user@host from SIGNON)",
				get_id(&me, client_p), parv[1], me.name);

		kill_client_serv_butone(client_p, source_p,
			"%s (Bad user@host from SIGNON)", me.name);
		source_p->flags |= FLAGS_KILLED;
		exit_client(NULL, source_p, &me, "Bad user@host from SIGNON");
		return;
	}

	newts = atol(parv[4]);

	if (!strcmp(parv[5], "0"))
		login[0] = '\0';
	else if (*parv[5] != '*')
	{
		if (clean_nick(parv[5], 0, 1))
			op_strlcpy(login, parv[5], NICKLEN + 1);
		else
			return;
	}
	else
		login[0] = '\0';

	target_p = find_named_client(parv[1]);
	if (target_p != NULL && target_p != source_p)
	{
		if (IsUnknown(target_p))
		{
			exit_client(NULL, target_p, &me, "Overridden");
		}
		else if (!newts || !target_p->tsinfo ||
			 newts == target_p->tsinfo || !source_p->user)
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Nick change collision from SIGNON from %s to %s"
				"(%s <- %s)(both killed)",
				source_p->name, target_p->name,
				target_p->from->name, client_p->name);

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
			return;
		}
		else
		{
			sameuser = !irccmp(target_p->username, source_p->username) &&
				!irccmp(target_p->host, source_p->host);

			if ((sameuser && newts < target_p->tsinfo) ||
			    (!sameuser && newts > target_p->tsinfo))
			{
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
					"Nick change collision from SIGNON from %s to %s"
					"(%s <- %s)(%s killed)",
					source_p->name, target_p->name,
					target_p->from->name, client_p->name,
					sameuser ? "older" : "newer");

				ServerStats.is_kill++;
				sendto_one_numeric(target_p, ERR_NICKCOLLISION,
					form_str(ERR_NICKCOLLISION), target_p->name);

				kill_client_serv_butone(client_p, source_p,
					"%s (Nick change collision)", me.name);
				source_p->flags |= FLAGS_KILLED;

				exit_client(client_p, source_p, &me,
					sameuser ? "Nick collision(old)" : "Nick collision(new)");
				return;
			}
			else
			{
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
					"Nick collision from SIGNON on %s"
					"(%s <- %s)(%s killed)",
					target_p->name, target_p->from->name, client_p->name,
					sameuser ? "older" : "newer");

				sendto_one_numeric(target_p, ERR_NICKCOLLISION,
					form_str(ERR_NICKCOLLISION), target_p->name);

				kill_client_serv_butone(client_p, target_p,
					"%s (Nick collision)", me.name);
				ServerStats.is_kill++;
				target_p->flags |= FLAGS_KILLED;
				exit_client(client_p, target_p, &me, "Nick collision");
			}
		}
	}

	send_signon(client_p, source_p, parv[1], parv[2], parv[3], newts, login);
}

static void
send_signon(struct Client *client_p, struct Client *target_p,
	const char *nick, const char *user, const char *host,
	unsigned int newts, const char *login)
{
	sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
		":%s SIGNON %s %s %s %ld %s",
		use_id(target_p), nick, user, host,
		(long)target_p->tsinfo, *login ? login : "0");

	op_strlcpy(target_p->user->suser, login, sizeof(target_p->user->suser));

	change_nick_user_host(target_p, nick, user, host, newts,
		"Signing %s (%s)", *login ? "in" : "out", nick);
}
