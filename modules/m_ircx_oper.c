/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_oper.c: IRCX operator tools: GAG mode (+z) and OPFORCE commands.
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
 * Unified IRCX operator tools per draft-pfenning-irc-extensions-04.
 *
 * Provides:
 *   - GAG user mode (+z): silences a user globally (oper-only set/unset)
 *   - OPFORCE command: unified oper channel force command
 *     OPFORCE JOIN <channel>     - force-join a channel
 *     OPFORCE OP <channel>       - force-op self on channel
 *     OPFORCE KICK <chan> <nick>  - force-kick a user
 *     OPFORCE MODE <chan> <modes> - force-set channel modes
 *   - Hooks into message sending to enforce GAG silently
 *   - Server-to-server propagation of GAG via user mode 'z'
 *
 * Per IRCX spec:
 *   - GAG mode is applied by sysop/sysop manager
 *   - User may NOT be notified when GAG is applied
 *   - Server discards all messages from gagged users
 */

#include "stdinc.h"
#include "bans_db.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "hook.h"
#include "match.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "parse.h"
#include "privilege.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"

static const char ircx_oper_desc[] =
	"Provides IRCX operator tools: GAG mode (+z), OPFORCE commands";

/*
 * Persistent GAG list - stores user@host masks that persist across reconnects.
 * Per IRCX spec, gagged users have ALL messages silently discarded.
 */
struct gag_entry {
	char *mask;    /* user@host mask */
	char *setter;  /* who set the gag */
	time_t when;   /* when it was set */
	time_t hold;   /* expiry time (0 = permanent) */
	op_dlink_node node;
};

static op_dlink_list gag_list = { NULL, NULL, 0 };

static void hook_gag_privmsg_channel(void *vdata);
static void hook_gag_privmsg_user(void *vdata);
static void hook_gag_umode_changed(void *vdata);
static void hook_gag_new_local_user(void *vdata);
static void hook_gag_burst_finished(void *vdata);

mapi_hfn_list_av1 ircx_oper_hfnlist[] = {
	{ "privmsg_channel", (hookfn) hook_gag_privmsg_channel, HOOK_HIGHEST },
	{ "privmsg_user",    (hookfn) hook_gag_privmsg_user,    HOOK_HIGHEST },
	{ "umode_changed",   (hookfn) hook_gag_umode_changed,   HOOK_NORMAL  },
	{ "new_local_user",  (hookfn) hook_gag_new_local_user,  HOOK_NORMAL  },
	{ "burst_finished",  (hookfn) hook_gag_burst_finished,  HOOK_NORMAL  },
	{ NULL, NULL, HOOK_NORMAL }
};

/* check if a client matches any persistent gag entry */
static struct gag_entry *
find_gag_match(struct Client *client_p)
{
	char buf[USERLEN + HOSTLEN + 2];

	snprintf(buf, sizeof buf, "%s@%s", client_p->username, client_p->host);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;

		if (ge->hold && ge->hold <= op_current_time())
			continue;

		if (match(ge->mask, buf))
			return ge;
	}

	/* also check against sockhost (IP) */
	snprintf(buf, sizeof buf, "%s@%s", client_p->username, client_p->sockhost);
	OP_DLINK_FOREACH(ptr, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;

		if (ge->hold && ge->hold <= op_current_time())
			continue;

		if (match(ge->mask, buf))
			return ge;
	}

	return NULL;
}

/*
 * add_gag_entry - add a gag to the in-memory list and optionally persist it.
 *
 * When persist is true, the entry is written to bans_db so it survives a
 * full server restart.  Pass persist=false when restoring from the database
 * to avoid writing the entry back unnecessarily.
 */
static void
add_gag_entry(struct Client *source_p, const char *mask, const char *setter,
              time_t hold, bool persist)
{
	struct gag_entry *ge = op_malloc(sizeof(struct gag_entry));

	ge->mask   = op_strdup(mask);
	ge->setter = op_strdup(setter);
	ge->when   = op_current_time();
	ge->hold   = hold;
	op_dlinkAdd(ge, &ge->node, &gag_list);

	if (persist)
	{
		bans_db_add(BAN_GAG, mask, NULL,
		            source_p ? get_oper_name(source_p) : setter,
		            setter, hold == 0, hold);
	}
}

static void
remove_gag_entry(const char *mask)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;

		if (!irccmp(ge->mask, mask))
		{
			bans_db_del(BAN_GAG, ge->mask, NULL);
			op_dlinkDelete(&ge->node, &gag_list);
			op_free(ge->mask);
			op_free(ge->setter);
			op_free(ge);
			return;
		}
	}
}

static void
expire_gag_entries(void *unused)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;

		if (ge->hold && ge->hold <= op_current_time())
		{
			bans_db_del(BAN_GAG, ge->mask, NULL);
			op_dlinkDelete(&ge->node, &gag_list);
			op_free(ge->mask);
			op_free(ge->setter);
			op_free(ge);
		}
	}
}

static struct ev_entry *expire_gag_ev = NULL;

/*
 * GAG user mode (+z)
 *
 * Per IRCX spec: the server will discard all messages from a user
 * with GAG mode to any other user or to any channel.  The mode is
 * set by sysop/sysop manager (IRC oper) and may not be removed by
 * the user.  The user may not be notified when this mode is applied.
 */
static void
hook_gag_privmsg_channel(void *vdata)
{
	hook_data_privmsg_channel *data = vdata;

	if (IsGagged(data->source_p))
	{
		/* IRC operators and admins are never silenced, regardless of GAG. */
		if (IsOper(data->source_p) || IsAdmin(data->source_p))
			return;

		/* silently discard - per IRCX spec, user is not told */
		data->approved = ERR_CANNOTSENDTOCHAN;
	}
}

static void
hook_gag_privmsg_user(void *vdata)
{
	hook_data_privmsg_user *data = vdata;

	if (IsGagged(data->source_p))
	{
		/* IRC operators and admins are never silenced, regardless of GAG. */
		if (IsOper(data->source_p) || IsAdmin(data->source_p))
			return;

		/* silently discard */
		data->approved = ERR_CANNOTSENDTOUSER;
	}
}

/*
 * Enforce GAG mode restrictions:
 * - Non-opers cannot set +z on themselves
 * - Non-opers cannot remove +z from themselves
 * - GAG flag is always synced with the user mode
 */
static void
hook_gag_umode_changed(void *vdata)
{
	hook_data_umode_changed *data = vdata;
	struct Client *source_p = data->client;

	if (!MyClient(source_p))
		return;

	/* non-oper tried to set +z on themselves - disallow */
	if ((source_p->umodes & user_modes['z']) && !IsOper(source_p))
	{
		if (!(data->oldumodes & user_modes['z']))
		{
			source_p->umodes &= ~user_modes['z'];
			return;
		}
	}

	/*
	 * Defensive guard: if the GAG bit appears at the same time as the user
	 * gains UMODE_OPER (i.e. via oper_up) but was not previously set, treat
	 * it as an accidental collision artefact and clear it rather than gagging
	 * the freshly-opered user.  With 'z' as the GAG letter this situation
	 * should not occur in practice, but the check costs nothing.
	 */
	if (!(data->oldumodes & UMODE_OPER) && IsOper(source_p) &&
	    (source_p->umodes & user_modes['z']) &&
	    !(data->oldumodes & user_modes['z']))
	{
		source_p->umodes &= ~user_modes['z'];
		return;
	}

	/* sync FLAGS_GAGGED with user mode */
	if (source_p->umodes & user_modes['z'])
	{
		SetGagged(source_p);
	}
	else
	{
		/* only allow oper to remove +z (GAG) */
		if ((data->oldumodes & user_modes['z']) && !IsOper(source_p))
		{
			/* re-apply +z (GAG), user can't remove it */
			source_p->umodes |= user_modes['z'];
		}
		else
		{
			ClearGagged(source_p);
		}
	}
}

/*
 * new_local_user hook: check persistent gag list on connect.
 * If a newly registered user matches a stored gag entry, re-apply +z (GAG).
 */
static void
hook_gag_new_local_user(void *vdata)
{
	struct Client *source_p = vdata;

	struct gag_entry *ge = find_gag_match(source_p);
	if (ge != NULL)
	{
		SetGagged(source_p);
		if (user_modes['z'])
			source_p->umodes |= user_modes['z'];
	}
}

/*
 * GAG command - opers can gag/ungag other users
 * GAG <nick>       - toggle gag on user
 * GAG <nick> ON    - gag user
 * GAG <nick> OFF   - ungag user
 * GAG LIST         - show persistent gag list
 * GAG CLEAR        - clear all persistent gags and ungag all users
 *
 * Gagging is persistent: the user@host mask is stored and checked
 * on reconnect.  Operators cannot gag themselves.
 */
static void
m_gag(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (!IsOper(source_p))
	{
		sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
		return;
	}

	if (parc < 2 || EmptyString(parv[1]))
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			me.name, source_p->name, "GAG");
		return;
	}

	/* GAG LIST - show all persistent gag entries */
	if (!op_strcasecmp(parv[1], "LIST"))
	{
		sendto_one_notice(source_p, ":--- Persistent gag list ---");
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, gag_list.head)
		{
			struct gag_entry *ge = ptr->data;

			if (ge->hold && ge->hold <= op_current_time())
				continue;

			if (ge->hold)
				sendto_one_notice(source_p, ":%s (by %s, expires in %lds)",
					ge->mask, ge->setter,
					(long)(ge->hold - op_current_time()));
			else
				sendto_one_notice(source_p, ":%s (by %s, permanent)",
					ge->mask, ge->setter);
		}
		sendto_one_notice(source_p, ":--- End of gag list ---");
		return;
	}

	/* GAG CLEAR - remove all persistent gags and ungag all affected users */
	if (!op_strcasecmp(parv[1], "CLEAR"))
	{
		op_dlink_node *ptr, *next;

		OP_DLINK_FOREACH_SAFE(ptr, next, gag_list.head)
		{
			struct gag_entry *ge = ptr->data;
			bans_db_del(BAN_GAG, ge->mask, NULL);
			op_dlinkDelete(&ge->node, &gag_list);
			op_free(ge->mask);
			op_free(ge->setter);
			op_free(ge);
		}

		/* ungag all currently gagged local users */
		OP_DLINK_FOREACH(ptr, lclient_list.head)
		{
			struct Client *lc = ptr->data;
			if (IsGagged(lc))
			{
				ClearGagged(lc);
				if (user_modes['z'])
					lc->umodes &= ~user_modes['z'];
			}
		}

		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
			":%s ENCAP * GAG_CLEAR",
			use_id(source_p));

		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			"%s has cleared all gags", get_oper_name(source_p));
		sendto_one_notice(source_p, ":All gags have been cleared");
		return;
	}

	struct Client *target_p = find_named_person(parv[1]);
	if (target_p == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOSUCHNICK,
			form_str(ERR_NOSUCHNICK), parv[1]);
		return;
	}

	/* operators cannot gag themselves */
	if (target_p == source_p)
	{
		sendto_one_notice(source_p, ":You cannot gag yourself");
		return;
	}

	int set_gag;
	if (parc >= 3 && !op_strcasecmp(parv[2], "OFF"))
		set_gag = 0;
	else if (parc >= 3 && !op_strcasecmp(parv[2], "ON"))
		set_gag = 1;
	else
		set_gag = !IsGagged(target_p); /* toggle */

	if (set_gag)
	{
		char mask[USERLEN + HOSTLEN + 2];

		SetGagged(target_p);
		if (user_modes['z'])
			target_p->umodes |= user_modes['z'];

		/* store persistent gag entry by user@host */
		snprintf(mask, sizeof mask, "%s@%s", target_p->username, target_p->host);
		add_gag_entry(source_p, mask, get_oper_name(source_p), 0, true);

		/* propagate to other servers: user mode + persistent entry */
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
			":%s ENCAP * GAG %s ON",
			use_id(source_p), use_id(target_p));
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
			":%s ENCAP * GAG_ADD %s %s 0",
			use_id(source_p), mask, get_oper_name(source_p));

		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			"%s has gagged %s (%s)",
			get_oper_name(source_p), target_p->name, mask);
		sendto_one_notice(source_p, ":%s is now gagged (persistent: %s)",
			target_p->name, mask);
		/* per IRCX spec: user is NOT notified */
	}
	else
	{
		char mask[USERLEN + HOSTLEN + 2];

		ClearGagged(target_p);
		if (user_modes['z'])
			target_p->umodes &= ~user_modes['z'];

		/* remove persistent gag entry */
		snprintf(mask, sizeof mask, "%s@%s", target_p->username, target_p->host);
		remove_gag_entry(mask);

		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
			":%s ENCAP * GAG %s OFF",
			use_id(source_p), use_id(target_p));
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
			":%s ENCAP * GAG_DEL %s",
			use_id(source_p), mask);

		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			"%s has ungagged %s",
			get_oper_name(source_p), target_p->name);
		sendto_one_notice(source_p, ":%s is no longer gagged", target_p->name);
	}
}

static void
me_gag(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (parc < 3)
		return;

	struct Client *target_p = find_person(parv[1]);
	if (target_p == NULL)
		return;

	if (!op_strcasecmp(parv[2], "ON"))
	{
		char mask[USERLEN + HOSTLEN + 2];

		SetGagged(target_p);
		if (user_modes['z'])
			target_p->umodes |= user_modes['z'];

		/* store persistent gag entry for reconnect enforcement */
		snprintf(mask, sizeof mask, "%s@%s", target_p->username, target_p->host);
		add_gag_entry(source_p, mask, source_p->name, 0, true);
	}
	else
	{
		char mask[USERLEN + HOSTLEN + 2];

		ClearGagged(target_p);
		if (user_modes['z'])
			target_p->umodes &= ~user_modes['z'];

		snprintf(mask, sizeof mask, "%s@%s", target_p->username, target_p->host);
		remove_gag_entry(mask);
	}
}

/* remote GAG_CLEAR: clear all gags on this server */
static void
me_gag_clear(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	op_dlink_node *ptr, *next;

	/* clear the persistent list, removing each entry from bans_db */
	OP_DLINK_FOREACH_SAFE(ptr, next, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;
		bans_db_del(BAN_GAG, ge->mask, NULL);
		op_dlinkDelete(&ge->node, &gag_list);
		op_free(ge->mask);
		op_free(ge->setter);
		op_free(ge);
	}

	/* ungag all local users */
	OP_DLINK_FOREACH(ptr, lclient_list.head)
	{
		struct Client *cp = ptr->data;
		if (IsGagged(cp))
		{
			ClearGagged(cp);
			if (user_modes['z'])
				cp->umodes &= ~user_modes['z'];
		}
	}
}

/*
 * GAG_ADD ENCAP: sync a persistent gag entry to remote servers.
 * :source ENCAP * GAG_ADD <mask> <setter> <hold>
 */
static void
me_gag_add(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (parc < 3)
		return;

	const char *mask   = parv[1];
	const char *setter = parv[2];
	time_t hold = 0;
	if (parc >= 4)
		hold = atol(parv[3]);

	/* avoid duplicates */
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;
		if (!irccmp(ge->mask, mask))
			return;
	}

	add_gag_entry(source_p, mask, setter, hold, true);
}

/*
 * GAG_DEL ENCAP: remove a persistent gag entry from remote servers.
 * :source ENCAP * GAG_DEL <mask>
 */
static void
me_gag_del(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (parc < 2)
		return;

	remove_gag_entry(parv[1]);
}

/*
 * restore_gag_from_db - bans_db_gag_fn callback used during module init.
 *
 * Called once per GAG row by bans_db_load_gags().  Adds each entry to the
 * in-memory gag_list without writing it back to the database (persist=false),
 * skipping duplicates.  Expired entries are handled inside bans_db_load_gags
 * before this callback is ever reached.
 */
static void
restore_gag_from_db(const char *mask, const char *setter,
                    const char *reason, time_t expire_at)
{
	/* Skip duplicates -- can happen if the module is reloaded. */
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;
		if (!irccmp(ge->mask, mask))
			return;
	}

	add_gag_entry(NULL, mask, setter, expire_at, false);
}

/*
 * burst_finished hook: send all persistent gag entries to newly linked server.
 */
static void
hook_gag_burst_finished(void *vdata)
{
	hook_data_client *hclientinfo = vdata;
	struct Client *server_p = hclientinfo->client;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;

		/* skip expired entries */
		if (ge->hold && ge->hold <= op_current_time())
			continue;

		sendto_one(server_p, ":%s ENCAP %s GAG_ADD %s %s %ld",
			use_id(&me), server_p->name,
			ge->mask, ge->setter, (long)ge->hold);
	}
}

/*
 * OPFORCE - unified oper channel tools
 *
 * OPFORCE JOIN <channel>          - force-join channel
 * OPFORCE OP <channel>            - force-op self on channel
 * OPFORCE KICK <channel> <nick> [reason]  - force-kick user
 * OPFORCE MODE <channel> <modes>  - force set modes
 * OPFORCE CLOSE <channel> [reason] - mass-kick and destroy channel
 *   If oper has +K (anonkill), kicks show as from "SYSTEM"
 * OPFORCE FLOOD <channel>          - reset channel flood throttle
 */
static void
m_opforce(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (!IsOper(source_p) || !IsOperAdmin(source_p))
	{
		sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
		return;
	}

	if (parc < 3)
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			me.name, source_p->name, "OPFORCE");
		return;
	}

	struct Channel *chptr;

	if (!op_strcasecmp(parv[1], "JOIN"))
	{
		/* OPFORCE JOIN <channel> */
		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		if (IsMember(source_p, chptr))
		{
			sendto_one_notice(source_p, ":You are already in %s", chptr->chname);
			return;
		}

		add_user_to_channel(chptr, source_p, CHFL_CHANOP);
		send_channel_join(chptr, source_p);
		sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			":%s MODE %s +o %s",
			me.name, chptr->chname, source_p->name);
		sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
			":%s SJOIN %ld %s + :@%s",
			me.id, (long)chptr->channelts,
			chptr->chname, use_id(source_p));

		sendto_wallops_flags(UMODE_WALLOP, &me,
			"OPFORCE: %s force-joined %s",
			get_oper_name(source_p), chptr->chname);
		return;
	}

	if (!op_strcasecmp(parv[1], "OP"))
	{
		/* OPFORCE OP <channel> */
		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		struct membership *msptr = find_channel_membership(chptr, source_p);
		if (msptr == NULL)
		{
			sendto_one_notice(source_p, ":You are not in %s", chptr->chname);
			return;
		}

		if (is_chanop(msptr))
		{
			sendto_one_notice(source_p, ":You are already opped in %s", chptr->chname);
			return;
		}

		msptr->flags |= CHFL_CHANOP;
		channel_recompute_membership(msptr);
		sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			":%s MODE %s +o %s",
			me.name, chptr->chname, source_p->name);
		sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
			":%s TMODE %ld %s +o %s",
			me.id, (long)chptr->channelts,
			chptr->chname, use_id(source_p));

		sendto_wallops_flags(UMODE_WALLOP, &me,
			"OPFORCE: %s opped themselves on %s",
			get_oper_name(source_p), chptr->chname);
		return;
	}

	if (!op_strcasecmp(parv[1], "KICK"))
	{
		/* OPFORCE KICK <channel> <nick> [reason] */
		if (parc < 4)
		{
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "OPFORCE KICK");
			return;
		}

		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		struct Client *target_p = find_named_person(parv[3]);
		if (target_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				form_str(ERR_NOSUCHNICK), parv[3]);
			return;
		}

		struct membership *target_msptr = find_channel_membership(chptr, target_p);
		if (target_msptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_USERNOTINCHANNEL,
				form_str(ERR_USERNOTINCHANNEL),
				target_p->name, chptr->chname);
			return;
		}

		const char *reason = (parc >= 5 && !EmptyString(parv[4])) ?
			parv[4] : source_p->name;

		sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			":%s KICK %s %s :%s",
			me.name, chptr->chname, target_p->name, reason);
		sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
			":%s KICK %s %s :%s",
			me.id, chptr->chname, use_id(target_p), reason);
		remove_user_from_channel(target_msptr);

		sendto_wallops_flags(UMODE_WALLOP, &me,
			"OPFORCE: %s kicked %s from %s (%s)",
			get_oper_name(source_p), target_p->name,
			chptr->chname, reason);
		return;
	}

	if (!op_strcasecmp(parv[1], "MODE"))
	{
		/* OPFORCE MODE <channel> <modes> [params] */
		if (parc < 4)
		{
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "OPFORCE MODE");
			return;
		}

		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		/* pass remaining args to set_channel_mode */
		set_channel_mode(client_p, source_p, chptr, NULL,
			parc - 3, &parv[3]);

		sendto_wallops_flags(UMODE_WALLOP, &me,
			"OPFORCE: %s set modes on %s: %s",
			get_oper_name(source_p), chptr->chname, parv[3]);
		return;
	}

	if (!op_strcasecmp(parv[1], "CLOSE"))
	{
		/* OPFORCE CLOSE <channel> [reason]
		 * Mass-kick all users from a channel and destroy it.
		 * Respects +K (anonymous kill mode): if the oper has +K set,
		 * the kick source shows as "SYSTEM" instead of the oper's name.
		 */
		if (parc < 3)
		{
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "OPFORCE CLOSE");
			return;
		}

		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		const char *reason = (parc >= 4 && !EmptyString(parv[3])) ?
			parv[3] : "Channel closed by server administrator";

		/* determine kick source: anonymous if oper has +K */
		bool anonymous = (user_modes['K'] && (source_p->umodes & user_modes['K']));
		const char *kickfrom    = me.name;
		const char *kickfrom_id = me.id;

		/* kick all members */
		op_dlink_node *ptr, *next_ptr;
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, chptr->members.head)
		{
			struct membership *msptr = ptr->data;
			struct Client *target_p = msptr->client_p;

			sendto_channel_local(source_p, ALL_MEMBERS, chptr,
				":%s KICK %s %s :Kicked by %s: %s",
				kickfrom, chptr->chname, target_p->name,
				anonymous ? "SYSTEM" : source_p->name, reason);
			sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
				":%s KICK %s %s :Kicked by %s: %s",
				kickfrom_id, chptr->chname, use_id(target_p),
				anonymous ? "SYSTEM" : source_p->name, reason);
			remove_user_from_channel(msptr);
		}

		sendto_wallops_flags(UMODE_WALLOP, &me,
			"OPFORCE: %s closed channel %s (%s)%s",
			get_oper_name(source_p), parv[2], reason,
			anonymous ? " [anonymous]" : "");

		sendto_one_notice(source_p, ":Channel %s has been closed", parv[2]);
		return;
	}

	if (!op_strcasecmp(parv[1], "FLOOD"))
	{
		/* OPFORCE FLOOD <channel> - reset channel flood throttle state */
		chptr = find_channel(parv[2]);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), parv[2]);
			return;
		}

		chptr->flood_noticed = 0;
		chptr->received_number_of_privmsgs = 0;
		chptr->first_received_message_time = 0;

		sendto_one_notice(source_p, ":Flood throttle cleared for %s", chptr->chname);
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"%s cleared flood throttle on %s",
			get_oper_name(source_p), chptr->chname);
		return;
	}

	sendto_one_notice(source_p,
		":Usage: OPFORCE {JOIN|OP|KICK|MODE|CLOSE|FLOOD} <channel> [args]");
}

/*
 * SVSJOIN <nick> <channel>
 *
 * Force-join a local user into a channel, bypassing all access checks.
 * The user is added as a normal member (no auto-op).  If the target is
 * not on this server the command is silently dropped; oper must use the
 * server the target is on.
 *
 * Requires: admin oper (+a).
 */
static void
m_svsjoin(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (!IsOper(source_p) || !IsOperAdmin(source_p))
	{
		sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
		return;
	}

	struct Client *target_p = find_person(parv[1]);
	if (target_p == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOSUCHNICK,
			form_str(ERR_NOSUCHNICK), parv[1]);
		return;
	}

	if (!MyClient(target_p))
	{
		sendto_one_notice(source_p, ":SVSJOIN: %s is not on this server",
			target_p->name);
		return;
	}

	struct Channel *chptr = find_channel(parv[2]);
	if (chptr == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
			form_str(ERR_NOSUCHCHANNEL), parv[2]);
		return;
	}

	if (IsMember(target_p, chptr))
	{
		sendto_one_notice(source_p, ":SVSJOIN: %s is already in %s",
			target_p->name, chptr->chname);
		return;
	}

	add_user_to_channel(chptr, target_p, CHFL_PEON);
	send_channel_join(chptr, target_p);
	sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
		":%s SJOIN %ld %s + :%s",
		me.id, (long)chptr->channelts,
		chptr->chname, use_id(target_p));

	sendto_wallops_flags(UMODE_WALLOP, &me,
		"SVSJOIN: %s force-joined %s into %s",
		get_oper_name(source_p), target_p->name, chptr->chname);
}

struct Message gag_msgtab = {
	"GAG", 0, 0, 0, 0,
	{mg_unreg, {m_gag, 2}, mg_ignore, mg_ignore, {me_gag, 3}, {m_gag, 2}}
};

struct Message gag_clear_msgtab = {
	"GAG_CLEAR", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_gag_clear, 1}, mg_ignore}
};

struct Message gag_add_msgtab = {
	"GAG_ADD", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_gag_add, 3}, mg_ignore}
};

struct Message gag_del_msgtab = {
	"GAG_DEL", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_gag_del, 2}, mg_ignore}
};

struct Message opforce_msgtab = {
	"OPFORCE", 0, 0, 0, 0,
	{mg_unreg, {m_opforce, 3}, mg_ignore, mg_ignore, mg_ignore, {m_opforce, 3}}
};

struct Message svsjoin_msgtab = {
	"SVSJOIN", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {m_svsjoin, 3}}
};

mapi_clist_av1 ircx_oper_clist[] = {
	&gag_msgtab, &gag_clear_msgtab, &gag_add_msgtab,
	&gag_del_msgtab, &opforce_msgtab, &svsjoin_msgtab,
	NULL
};

static int
ircx_oper_init(void)
{
	/* register GAG user mode (+z) per IRCX spec section 7.2 */
	user_modes['z'] = find_umode_slot();
	construct_umodebuf();

	expire_gag_ev = op_event_add("expire_gag_entries", expire_gag_entries, NULL, 60);

	/*
	 * Load all stored GAG entries from the database directly.  For each row,
	 * restore_gag_from_db() adds it to gag_list.  After the load, re-apply
	 * GAG flags to any clients that are already connected (relevant for
	 * runtime module loads; a no-op at startup when no clients exist yet).
	 */
	bans_db_load_gags(restore_gag_from_db);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, lclient_list.head)
	{
		struct Client *cp = ptr->data;
		if (!MyClient(cp) || IsGagged(cp))
			continue;
		if (find_gag_match(cp) != NULL)
		{
			SetGagged(cp);
			if (user_modes['z'])
				cp->umodes |= user_modes['z'];
		}
	}

	return 0;
}

static void
ircx_oper_deinit(void)
{
	user_modes['z'] = 0;
	construct_umodebuf();

	if (expire_gag_ev)
		op_event_delete(expire_gag_ev);

	/* free all gag entries */
	op_dlink_node *ptr, *next;
	OP_DLINK_FOREACH_SAFE(ptr, next, gag_list.head)
	{
		struct gag_entry *ge = ptr->data;
		op_dlinkDelete(&ge->node, &gag_list);
		op_free(ge->mask);
		op_free(ge->setter);
		op_free(ge);
	}
}

DECLARE_MODULE_AV2(ircx_oper, ircx_oper_init, ircx_oper_deinit,
	ircx_oper_clist, NULL, ircx_oper_hfnlist, NULL, NULL, ircx_oper_desc);
