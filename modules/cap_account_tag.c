/*
 * ophion: an advanced internet relay chat daemon.
 * cap_account_tag.c: implement the account-tag IRCv3.2 capability.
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
#include "modules.h"
#include "hook.h"
#include "client.h"
#include "ircd.h"
#include "send.h"
#include "s_conf.h"
#include "s_user.h"
#include "s_serv.h"
#include "numeric.h"
#include "chmode.h"
#include "inline/stringops.h"

static const char cap_account_tag_desc[] =
	"Provides the account-tag client capability";

static void cap_account_tag_process(hook_data *);

unsigned int CLICAP_ACCOUNT_TAG = 0;

mapi_hfn_list_av1 cap_account_tag_hfnlist[] = {
	{ "outbound_msgbuf", (hookfn) cap_account_tag_process, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

mapi_cap_list_av2 cap_account_tag_cap_list[] = {
	{ MAPI_CAP_CLIENT, "account-tag", NULL, &CLICAP_ACCOUNT_TAG },
	{ 0, NULL, NULL, NULL },
};

/*
 * cap_account_tag_process
 *
 * Appends the account tag to an outbound message buffer when the
 * originating client is a person with a services account set.
 */
static void
cap_account_tag_process(hook_data *data)
{
	struct MsgBuf *msgbuf = data->arg1;

	if (data->client == NULL)
		return;

	if (!IsPerson(data->client))
		return;

	if (!*data->client->user->suser)
		return;

	msgbuf_append_tag(msgbuf, "account", data->client->user->suser,
	                  CLICAP_ACCOUNT_TAG);
}

DECLARE_MODULE_AV2(cap_account_tag, NULL, NULL, NULL, NULL,
                   cap_account_tag_hfnlist, cap_account_tag_cap_list,
                   NULL, cap_account_tag_desc);
