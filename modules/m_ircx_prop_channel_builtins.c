/*
 * modules/m_ircx_prop_channel_builtins.c
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "stdinc.h"
#include "capability.h"
#include "channel.h"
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
#include "match.h"
#include "propertyset.h"

static const char ircx_prop_channel_builtins_desc[] =
	"Provides IRCX built-in channel properties (OID, NAME, CREATION, TOPIC, MEMBERKEY, LANGUAGE, SUBJECT)";

static void h_prop_list_append(void *);
static void h_prop_chan_write(void *);
static void h_prop_show(void *);
static void h_prop_change(void *);
static void h_prop_key_exists_cb(void *);

mapi_hfn_list_av1 ircx_prop_channel_builtins_hfnlist[] = {
	{ "prop_list_append", (hookfn) h_prop_list_append, HOOK_NORMAL },
	{ "prop_chan_write", (hookfn) h_prop_chan_write, HOOK_NORMAL },
	{ "prop_show", (hookfn) h_prop_show, HOOK_NORMAL },
	{ "prop_change", (hookfn) h_prop_change, HOOK_NORMAL },
	{ "prop_key_exists", (hookfn) h_prop_key_exists_cb, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(ircx_prop_channel_builtins, NULL, NULL, NULL, NULL,
	ircx_prop_channel_builtins_hfnlist, NULL, NULL, ircx_prop_channel_builtins_desc);

static inline bool
key_matches(const char *keys, const char *name)
{
	return keys == NULL || match(keys, name);
}

/*
 * Emit computed/virtual channel properties during PROP listing.
 *
 * Per the IRCX draft spec (draft-pfenning-irc-extensions-04), channels
 * expose these built-in properties:
 *
 *   OID       - channel unique object identifier (read-only)
 *   NAME      - channel name (read-only)
 *   CREATION  - channel creation timestamp (read-only)
 *   TOPIC     - channel topic (read/write, linked to channel topic)
 *   LANGUAGE  - channel language code (read/write, stored in prop_list)
 *   SUBJECT   - channel subject (read/write, stored in prop_list)
 *   MEMBERKEY - channel join key (write-only, linked to +k mode)
 *
 * The first three are computed from channel state and never stored in
 * prop_list.  TOPIC is read from channel state but writes go through
 * the prop system.  MEMBERKEY is write-only (never shown in listings).
 * LANGUAGE and SUBJECT are ordinary stored properties but mentioned in
 * the spec.
 */
static void
h_prop_list_append(void *vdata)
{
	hook_data_prop_list *data = vdata;
	char numbuf[64];

	if (!IsChanPrefix(*data->target))
		return;

	struct Channel *chptr = (struct Channel *)data->target_ptr;
	if (chptr == NULL)
		return;

	/* OID: use channel name as unique identifier */
	if (key_matches(data->keys, "OID"))
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "OID", chptr->chname);
	}

	/* NAME: channel display name */
	if (key_matches(data->keys, "NAME"))
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "NAME", chptr->chname);
	}

	/* CREATION: channel creation timestamp */
	if (key_matches(data->keys, "CREATION"))
	{
		snprintf(numbuf, sizeof numbuf, "%ld", (long)chptr->channelts);
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "CREATION", numbuf);
	}

	/* TOPIC: from channel state */
	if (key_matches(data->keys, "TOPIC"))
	{
		const char *topic_str = chptr->topic ? chptr->topic : "";
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "TOPIC", topic_str);
	}

	/* MEMBERCOUNT: current member count (read-only) */
	if (key_matches(data->keys, "MEMBERCOUNT"))
	{
		snprintf(numbuf, sizeof numbuf, "%lu",
			(unsigned long)op_dlink_list_length(&chptr->members));
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "MEMBERCOUNT", numbuf);
	}

	/* MEMBERKEY: show current +k value to channel operators only.
	 * Per IRCX spec, MEMBERKEY is write-only for non-ops, but
	 * channel operators can see the current key value. This ensures
	 * MEMBERKEY and +k stay in sync. */
	if (key_matches(data->keys, "MEMBERKEY") && *chptr->mode.key)
	{
		struct membership *msptr = find_channel_membership(chptr, data->client);
		if (msptr != NULL && (is_chanop(msptr) || is_admin(msptr)))
		{
			sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
				data->target, "MEMBERKEY", chptr->mode.key);
		}
	}

	/* MEMBERLIMIT: current +l value (wraps mode, read-only via PROP listing) */
	if (key_matches(data->keys, "MEMBERLIMIT") && chptr->mode.limit > 0)
	{
		snprintf(numbuf, sizeof numbuf, "%d", chptr->mode.limit);
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "MEMBERLIMIT", numbuf);
	}

	/* PICS: content rating string (stored in prop_list, chanop write) */
	if (key_matches(data->keys, "PICS"))
	{
		struct Property *pics_prop = propertyset_find(&chptr->prop_list, "PICS");
		if (pics_prop && pics_prop->value)
			sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
				data->target, "PICS", pics_prop->value);
	}

	/* LAG: per-channel message delay 0-2 seconds (stored in prop_list) */
	if (key_matches(data->keys, "LAG"))
	{
		struct Property *lag_prop = propertyset_find(&chptr->prop_list, "LAG");
		if (lag_prop && lag_prop->value)
			sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
				data->target, "LAG", lag_prop->value);
	}

	/* CLIENT: client metadata string, visible to channel operators only */
	if (key_matches(data->keys, "CLIENT"))
	{
		struct membership *msptr = find_channel_membership(chptr, data->client);
		if (msptr != NULL && (is_chanop(msptr) || is_admin(msptr)))
		{
			struct Property *client_prop = propertyset_find(&chptr->prop_list, "CLIENT");
			if (client_prop && client_prop->value)
				sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
					data->target, "CLIENT", client_prop->value);
		}
	}
}

/*
 * Enforce write permissions on built-in channel properties.
 *
 * Read-only properties (OID, NAME, CREATION) are never writable.
 * TOPIC requires chanop.
 * MEMBERKEY requires chanop.
 */
static void
h_prop_chan_write(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	if (!IsChanPrefix(*data->target))
		return;

	/* read-only properties: deny all writes */
	if (!op_strcasecmp(data->key, "OID") ||
	    !op_strcasecmp(data->key, "NAME") ||
	    !op_strcasecmp(data->key, "CREATION"))
	{
		data->approved = 0;
		return;
	}

	/* TOPIC: requires chanop to write */
	if (!op_strcasecmp(data->key, "TOPIC"))
	{
		data->approved = data->alevel >= CHFL_CHANOP;
		return;
	}

	/* MEMBERKEY: requires chanop to write */
	if (!op_strcasecmp(data->key, "MEMBERKEY"))
	{
		data->approved = data->alevel >= CHFL_CHANOP;
		return;
	}

	/* MEMBERLIMIT: requires chanop; value must be a non-negative integer */
	if (!op_strcasecmp(data->key, "MEMBERLIMIT"))
	{
		if (data->alevel < CHFL_CHANOP)
		{
			data->approved = 0;
			return;
		}
		if (data->value)
		{
			int lim = atoi(data->value);
			data->approved = (lim >= 0);
		}
		else
			data->approved = 1;  /* NULL value = clear limit (-l) */
		return;
	}

	/* PICS: content rating string — requires chanop to write */
	if (!op_strcasecmp(data->key, "PICS"))
	{
		data->approved = data->alevel >= CHFL_CHANOP;
		return;
	}

	/* LAG: 0-2 second fake lag — requires chanop; validate range */
	if (!op_strcasecmp(data->key, "LAG"))
	{
		if (data->alevel < CHFL_CHANOP)
		{
			data->approved = 0;
			return;
		}
		if (data->value)
		{
			int lag_val = atoi(data->value);
			data->approved = (lag_val >= 0 && lag_val <= 2);
		}
		else
			data->approved = 1;  /* NULL value = clear LAG */
		return;
	}

	/* CLIENT: client metadata — requires chanop to write */
	if (!op_strcasecmp(data->key, "CLIENT"))
	{
		data->approved = data->alevel >= CHFL_CHANOP;
		return;
	}
}

/*
 * Filter visibility of properties during listing.
 *
 * MEMBERKEY is write-only per IRCX spec, so hide it from listings.
 */
static void
h_prop_show(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	if (!IsChanPrefix(*data->target))
		return;

	if (!op_strcasecmp(data->key, "MEMBERKEY"))
		data->approved = 0;

	/*
	 * TOPIC is synthesized by h_prop_list_append from chptr->topic so
	 * that it always reflects the live channel topic.  Hide any stale
	 * stored copy in prop_list to avoid duplicate RPL_PROPLIST lines.
	 */
	if (!op_strcasecmp(data->key, "TOPIC"))
		data->approved = 0;

	/* CLIENT is visible only to channel operators */
	if (!op_strcasecmp(data->key, "CLIENT"))
	{
		struct Channel *chptr2 = find_channel(data->target);
		if (chptr2 == NULL)
		{
			data->approved = 0;
			return;
		}
		struct membership *msptr = find_channel_membership(chptr2,
			(struct Client *)data->client);
		data->approved = (msptr != NULL && (is_chanop(msptr) || is_admin(msptr)));
	}
}

/*
 * Intercept property changes and apply side effects to channel state.
 *
 * TOPIC: update the channel's actual topic.
 * MEMBERKEY: set the channel key mode (+k/-k).
 */
static void
h_prop_change(void *vdata)
{
	hook_data_prop_activity *data = vdata;
	char prefix[BUFSIZE];

	if (!IsChanPrefix(*data->target))
		return;

	struct Channel *chptr = (struct Channel *)data->target_ptr;
	if (chptr == NULL)
		return;

	if (IsPerson(data->client))
		snprintf(prefix, sizeof prefix, "%s!%s@%s",
			data->client->name, data->client->username, data->client->host);
	else
		op_strlcpy(prefix, data->client->name, sizeof prefix);

	/* TOPIC property -> channel topic */
	if (!op_strcasecmp(data->key, "TOPIC"))
	{
		const char *new_topic = data->value ? data->value : "";
		set_channel_topic(chptr, new_topic, prefix, op_current_time());

		/* notify local channel members of the topic change */
		sendto_channel_local((struct Client *)data->client, ALL_MEMBERS, chptr,
			":%s TOPIC %s :%s",
			prefix, chptr->chname,
			chptr->topic ? chptr->topic : "");

		/* TOPIC is the live channel state; don't keep a stale copy in
		 * prop_list (h_prop_list_append always reads from chptr->topic). */
		propertyset_delete((op_dlink_list *)data->prop_list, "TOPIC");
		return;
	}

	/* MEMBERKEY property -> +k/-k mode */
	if (!op_strcasecmp(data->key, "MEMBERKEY"))
	{
		if (data->value && *data->value)
		{
			const char *para[] = {"+k", data->value};
			set_channel_mode((struct Client *)data->client, &me, chptr, NULL, 2, para);
		}
		else
		{
			const char *para[] = {"-k", "*"};
			set_channel_mode((struct Client *)data->client, &me, chptr, NULL, 2, para);
		}

		/* remove from prop_list since this is stored as a mode */
		propertyset_delete((op_dlink_list *)data->prop_list, "MEMBERKEY");
		return;
	}

	/* MEMBERLIMIT property -> +l/-l mode (mirrors MEMBERKEY pattern exactly) */
	if (!op_strcasecmp(data->key, "MEMBERLIMIT"))
	{
		if (data->value && *data->value && atoi(data->value) > 0)
		{
			const char *para[] = {"+l", data->value};
			set_channel_mode((struct Client *)data->client, &me, chptr, NULL, 2, para);
		}
		else
		{
			const char *para[] = {"-l"};
			set_channel_mode((struct Client *)data->client, &me, chptr, NULL, 1, para);
		}

		/* remove from prop_list since this is stored as a mode */
		propertyset_delete((op_dlink_list *)data->prop_list, "MEMBERLIMIT");
		return;
	}
}

/*
 * h_prop_key_exists_cb - tell the prop core which channel keys are synthesized
 *
 * OID, NAME, CREATION, MEMBERCOUNT, and TOPIC are computed from channel
 * state, never stored in prop_list.  Without this hook, a specific-key
 * PROP query for these would return ERR_PROP_MISSING (919) before
 * h_prop_list_append ever gets to emit the synthesized value.
 *
 * MEMBERKEY is mode-backed; MEMBERLIMIT is mode-backed — both are handled
 * separately (they appear in prop_list only while being written and are
 * immediately deleted by h_prop_change, so reading them requires this hook too
 * when no mode is currently set).
 */
static void
h_prop_key_exists_cb(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	if (!IsChanPrefix(*data->target))
		return;

	if (!op_strcasecmp(data->key, "OID")         ||
	    !op_strcasecmp(data->key, "NAME")         ||
	    !op_strcasecmp(data->key, "CREATION")     ||
	    !op_strcasecmp(data->key, "TOPIC")        ||
	    !op_strcasecmp(data->key, "MEMBERCOUNT")  ||
	    !op_strcasecmp(data->key, "MEMBERKEY")    ||
	    !op_strcasecmp(data->key, "MEMBERLIMIT"))
	{
		data->approved = 1;
	}
}
