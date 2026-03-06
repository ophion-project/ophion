/*
 * ophion: an advanced internet relay chat daemon.
 * cap_server_time.c: implement the server-time IRCv3.2 capability.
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

static const char cap_server_time_desc[] =
	"Provides the server-time client capability";

static void cap_server_time_process(hook_data *);

mapi_hfn_list_av1 cap_server_time_hfnlist[] = {
	{ "outbound_msgbuf", (hookfn) cap_server_time_process, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

mapi_cap_list_av2 cap_server_time_cap_list[] = {
	{ MAPI_CAP_CLIENT, "server-time", NULL, &CLICAP_SERVER_TIME },
	{ 0, NULL, NULL, NULL }
};

/*
 * cap_server_time_process
 *
 * Appends an ISO 8601 UTC timestamp tag to each outbound message buffer.
 * If a "time" tag is already present (e.g. set by a chathistory module
 * supplying a historical timestamp), the existing value is left untouched.
 */
static void
cap_server_time_process(hook_data *data)
{
	static char buf[BUFSIZE];
	struct MsgBuf *msgbuf = data->arg1;
	struct timeval tv;
	struct tm tm_buf;

	/*
	 * Skip injection if another module has already placed a time= tag
	 * (e.g. chathistory playback supplying a historical timestamp).
	 * msgbuf_replace_tag in that module will have set the correct value;
	 * we must not clobber it with the current wall-clock time.
	 */
	for (size_t i = 0; i < msgbuf->n_tags; i++) {
		if (strcmp(msgbuf->tags[i].key, "time") == 0)
			return;
	}

	if (!op_gettimeofday(&tv, NULL)) {
		if (strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S.",
		             gmtime_r(&tv.tv_sec, &tm_buf)) == 0)
			return;

		if (op_snprintf_append(buf, sizeof(buf), "%03uZ",
		                       (int)tv.tv_usec / 1000) < 0)
			return;

		msgbuf_append_tag(msgbuf, "time", buf, CLICAP_SERVER_TIME);
	}
}

DECLARE_MODULE_AV2(cap_server_time, NULL, NULL, NULL, NULL,
                   cap_server_time_hfnlist, cap_server_time_cap_list,
                   NULL, cap_server_time_desc);
