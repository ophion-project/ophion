/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_prop_user_profile.c: Provides IRCX user profile properties.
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
 * IRCX user profile properties
 *
 * This module allows users to set personal profile properties on
 * themselves via the PROP command.  The following profile properties
 * are supported:
 *
 *   URL       - User's website URL
 *   GENDER    - User's gender identity
 *   PICTURE   - URL to a user avatar/picture
 *   LOCATION  - User's geographic location
 *   BIO       - Short biography/description
 *   REALNAME  - Alternative display name
 *   EMAIL     - Contact email address
 *
 * All profile properties are optional and user-writable only for the
 * owning user (you can only set your own profile).  Opers can view
 * any user's properties but cannot write them.
 *
 * Properties are propagated to other servers via TPROP/BTPROP and
 * are visible to any user via PROP <nick>.
 *
 * Size limits: each profile property value is limited to 200 chars.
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
#include "s_newconf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"
#include "hash.h"
#include "propertyset.h"
#include "geoip.h"

static const char ircx_prop_user_profile_desc[] =
	"Provides IRCX user profile properties (URL, GENDER, PICTURE, LOCATION, BIO, etc)";

#define MAX_PROFILE_VALUE_LEN 200

static const char *allowed_profile_keys[] = {
	"URL",
	"GENDER",
	"PICTURE",
	"LOCATION",
	"BIO",
	"REALNAME",
	"EMAIL",
	NULL
};

static bool
is_profile_key(const char *key)
{
	for (const char **entry = allowed_profile_keys; *entry != NULL; entry++)
	{
		if (!op_strcasecmp(key, *entry))
			return true;
	}
	return false;
}

/*
 * Hook into prop_user_write: allow writes only for known profile keys
 * and enforce the value length limit.
 */
static void
h_prop_user_write(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	/* only handle user targets (not channels or accounts) */
	if (IsChanPrefix(*data->target))
		return;

	if (!is_profile_key(data->key))
	{
		/* unknown profile key -- deny write */
		data->approved = 0;
		return;
	}

	/* enforce value length limit */
	if (data->value != NULL && strlen(data->value) > MAX_PROFILE_VALUE_LEN)
	{
		data->approved = 0;
		return;
	}

	/* allow the write */
	data->approved = 1;
}

/* GeoIP synthesized property keys exposed via PROP */
static const char *geoip_prop_keys[] = {
	"COUNTRY", "REGION", "CITY", "ASN", "ASORG", NULL
};

/* Returns true if source_p may see geo data for target_p */
static bool
can_see_geoip(const struct Client *source_p, const struct Client *target_p)
{
	return IsOper(source_p) || HasPrivilege(source_p, "auspex") || source_p == target_p;
}

/*
 * Hook into prop_list_append: emit computed NICK property for users,
 * and GeoIP properties (COUNTRY, REGION, CITY, ASN, ASORG) for local
 * clients where geo data is available.
 */
static void
h_prop_list_append(void *vdata)
{
	hook_data_prop_list *data = vdata;

	/* only for user targets */
	if (IsChanPrefix(*data->target))
		return;

	struct Client *target_p = find_client(data->target);
	if (target_p == NULL || target_p->user == NULL)
		return;

	/* emit NICK as a virtual read-only property */
	if (data->keys == NULL || op_strcasestr(data->keys, "NICK") != NULL)
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "NICK", target_p->name);
	}

	/* GeoIP properties: only for local clients with geo data,
	 * visible to opers, auspex privilege holders, or the user themselves. */
	if (!MyClient(target_p) || target_p->localClient == NULL)
		return;
	if (target_p->localClient->geoip_country[0] == '\0')
		return;
	if (!can_see_geoip(data->client, target_p))
		return;

	if ((data->keys == NULL || op_strcasestr(data->keys, "COUNTRY") != NULL) &&
	    target_p->localClient->geoip_country[0] != '\0')
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "COUNTRY", target_p->localClient->geoip_country);
	}

	if ((data->keys == NULL || op_strcasestr(data->keys, "REGION") != NULL) &&
	    target_p->localClient->geoip_region[0] != '\0')
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "REGION", target_p->localClient->geoip_region);
	}

	if ((data->keys == NULL || op_strcasestr(data->keys, "CITY") != NULL) &&
	    target_p->localClient->geoip_city[0] != '\0')
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "CITY", target_p->localClient->geoip_city);
	}

	if ((data->keys == NULL || op_strcasestr(data->keys, "ASN") != NULL) &&
	    target_p->localClient->geoip_asn != 0)
	{
		char asn_str[16];
		snprintf(asn_str, sizeof asn_str, "%u", target_p->localClient->geoip_asn);
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "ASN", asn_str);
	}

	if ((data->keys == NULL || op_strcasestr(data->keys, "ASORG") != NULL) &&
	    target_p->localClient->geoip_asorg[0] != '\0')
	{
		sendto_one_numeric(data->client, RPL_PROPLIST, form_str(RPL_PROPLIST),
			data->target, "ASORG", target_p->localClient->geoip_asorg);
	}
}

/*
 * Hook into prop_key_exists: claim NICK as a synthesized user property.
 *
 * Without this, a specific-key query "PROP <nick> NICK" returns
 * ERR_PROP_MISSING (919) because NICK is never stored in prop_list —
 * it is synthesized from client->name by h_prop_list_append.
 */
static void
h_prop_key_exists_cb(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	/* only for user targets (not channels or account: prefixed names) */
	if (IsChanPrefix(*data->target))
		return;
	if (strncmp(data->target, "account:", 8) == 0)
		return;

	if (!op_strcasecmp(data->key, "NICK"))
	{
		data->approved = 1;
		return;
	}

	/* Claim GeoIP synthesized keys. */
	for (const char **k = geoip_prop_keys; *k != NULL; k++)
	{
		if (!op_strcasecmp(data->key, *k))
		{
			struct Client *target_p = find_client(data->target);
			if (target_p != NULL && MyClient(target_p) &&
			    target_p->localClient != NULL &&
			    target_p->localClient->geoip_country[0] != '\0' &&
			    can_see_geoip(data->client, target_p))
			{
				data->approved = 1;
			}
			return;
		}
	}
}

mapi_hfn_list_av1 ircx_prop_user_profile_hfnlist[] = {
	{ "prop_user_write", (hookfn) h_prop_user_write, HOOK_NORMAL },
	{ "prop_list_append", (hookfn) h_prop_list_append, HOOK_NORMAL },
	{ "prop_key_exists", (hookfn) h_prop_key_exists_cb, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(ircx_prop_user_profile, NULL, NULL, NULL, NULL,
	ircx_prop_user_profile_hfnlist, NULL, NULL, ircx_prop_user_profile_desc);
