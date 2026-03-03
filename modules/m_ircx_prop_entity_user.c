/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_prop_entity_user.c: IRCX PROP support for users.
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
#include "capability.h"
#include "client.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "monitor.h"
#include "numeric.h"
#include "s_assert.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"
#include "hash.h"
#include "propertyset.h"

static const char ircx_prop_entity_user_desc[] = "Provides IRCX PROP support for users";

static int h_prop_user_write;

mapi_hlist_av1 ircx_prop_entity_user_hlist[] = {
	{ "prop_user_write", &h_prop_user_write },
	{ NULL, NULL }
};

static void h_prop_burst_client(void *);
static void h_prop_match(void *);

mapi_hfn_list_av1 ircx_prop_entity_user_hfnlist[] = {
	{ "burst_client", (hookfn) h_prop_burst_client, HOOK_NORMAL },
	{ "prop_match", (hookfn) h_prop_match, HOOK_HIGHEST },
	{ NULL, NULL, HOOK_NORMAL }
};

static bool
can_write_to_user_property(struct Client *source_p, struct Client *target_p, const char *key, const char *value)
{
	/* external writes should be done via TPROP */
	if (source_p != target_p)
		return false;

	hook_data_prop_activity prop_activity;

	prop_activity.client = source_p;
	prop_activity.target = target_p->name;
	prop_activity.prop_list = &target_p->user->prop_list;
	prop_activity.key = key;
	prop_activity.value = value;
	prop_activity.alevel = CHFL_OWNER;
	prop_activity.approved = true;
	prop_activity.target_ptr = target_p;

	call_hook(h_prop_user_write, &prop_activity);

	return prop_activity.approved;
}

static void
h_prop_burst_client(void *vdata)
{
	hook_data_client *hclientinfo = vdata;
	struct Client *client_p = hclientinfo->client;
	struct Client *burst_p = hclientinfo->target;
	op_dlink_node *it;

	if (burst_p->user == NULL)
		return;

	if (op_dlink_list_length(&burst_p->user->prop_list) == 0)
		return;

	if (IsCapable(client_p, CAP_BPROP))
	{
		static char buf[BUFSIZE];
		char *t;
		int mlen, cur_len;

		cur_len = mlen = snprintf(buf, sizeof buf, ":%s BTPROP %s %ld :",
			me.id, use_id(burst_p), (long)burst_p->tsinfo);
		t = buf + mlen;

		OP_DLINK_FOREACH(it, burst_p->user->prop_list.head)
		{
			struct Property *prop = it->data;
			char entry[BUFSIZE];

			int elen = snprintf(entry, sizeof entry, "%ld %s %s",
				(long)prop->set_at, prop->name, prop->value);

			int need = elen + (cur_len > mlen ? 1 : 0);

			if (cur_len + need > BUFSIZE - 3)
			{
				if (cur_len > mlen)
				{
					sendto_one(client_p, "%s", buf);
					cur_len = mlen;
					t = buf + mlen;
				}

				if (mlen + elen > BUFSIZE - 3)
				{
					sendto_one(client_p, ":%s TPROP %s %ld %ld %s :%s",
						use_id(&me), use_id(burst_p),
						(long)burst_p->tsinfo, (long)prop->set_at,
						prop->name, prop->value);
					continue;
				}
			}

			if (cur_len > mlen)
			{
				*t++ = '\x1F';
				cur_len++;
			}

			memcpy(t, entry, elen);
			t += elen;
			cur_len += elen;
			*t = '\0';
		}

		if (cur_len > mlen)
			sendto_one(client_p, "%s", buf);
	}
	else
	{
		OP_DLINK_FOREACH(it, burst_p->user->prop_list.head)
		{
			struct Property *prop = it->data;

			sendto_one(client_p, ":%s TPROP %s %ld %ld %s :%s",
				use_id(&me), use_id(burst_p), burst_p->tsinfo, prop->set_at, prop->name, prop->value);
		}
	}
}

static void
h_prop_match(void *vdata)
{
	struct PropMatch *prop_match = vdata;
	struct Client *target_p = find_client(prop_match->target_name);

	if (prop_match->target)
		return;

	if (target_p == NULL || target_p->user == NULL)
	{
		sendto_one_numeric(prop_match->source_p, ERR_NOSUCHNICK, form_str(ERR_NOSUCHNICK), prop_match->target_name);
		return;
	}

	if (prop_match->match_request == PROP_WRITE)
		prop_match->match_grant =
			can_write_to_user_property(prop_match->source_p, target_p, prop_match->key, prop_match->value) ? PROP_WRITE : PROP_READ;
	else
		prop_match->match_grant = prop_match->match_request;

	prop_match->redistribute = true;
	prop_match->creation_ts = target_p->tsinfo;
	prop_match->prop_list = &target_p->user->prop_list;
	prop_match->target = target_p;
}

DECLARE_MODULE_AV2(ircx_prop_entity_user, NULL, NULL, NULL, ircx_prop_entity_user_hlist, ircx_prop_entity_user_hfnlist, NULL, NULL, ircx_prop_entity_user_desc);
