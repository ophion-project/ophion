/*
 * ophion: an advanced internet relay chat daemon.
 * cap_sts.c: implement the IRCv3 Strict Transport Security (sts) capability.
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

static const char cap_sts_desc[] =
	"Provides the sts client capability";

unsigned int CLICAP_STS = 0;

/*
 * sts_visible
 *
 * The STS capability is only advertised when STS is enabled in the
 * server configuration.
 */
static bool
sts_visible(struct Client *client_p)
{
	(void) client_p;

	return STSInfo.enabled != 0;
}

/*
 * sts_data
 *
 * Returns the CAP value string for the STS capability.  Plain-text
 * connections receive a port= redirect; TLS connections receive the
 * cache duration and optional preload flag.
 */
static const char *
sts_data(struct Client *client_p)
{
	static char buf[BUFSIZE];

	if (!IsSSL(client_p))
		snprintf(buf, sizeof buf, "port=%d", STSInfo.port);
	else
		snprintf(buf, sizeof buf, "duration=%ld%s",
		         STSInfo.duration, STSInfo.preload ? ",preload" : "");

	return buf;
}

static struct ClientCapability capdata_sts = {
	.visible = sts_visible,
	.data    = sts_data,
	.flags   = CLICAP_FLAGS_STICKY
};

mapi_cap_list_av2 cap_sts_cap_list[] = {
	{ MAPI_CAP_CLIENT, "sts", &capdata_sts, &CLICAP_STS },
	{ 0, NULL, NULL, NULL },
};

DECLARE_MODULE_AV2(cap_sts, NULL, NULL, NULL, NULL, NULL,
                   cap_sts_cap_list, NULL, cap_sts_desc);
