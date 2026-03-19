/*
 *  Ophion IRC Daemon
 *  m_server.c: Introduces a server.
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
 */

#include "stdinc.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "logger.h"
#include "s_serv.h"
#include "s_stats.h"
#include "scache.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char server_desc[] =
	"Provides the TS6 commands to introduce a new server to the network";

static void mr_server(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_server(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_sid(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mr_svssid(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static bool bogus_host(const char *host);
static void set_server_gecos(struct Client *, const char *);

struct Message server_msgtab = {
	"SERVER", 0, 0, 0, 0,
	{{mr_server, 4}, mg_reg, mg_ignore, {ms_server, 4}, mg_ignore, mg_reg}
};
struct Message sid_msgtab = {
	"SID", 0, 0, 0, 0,
	{mg_ignore, mg_reg, mg_ignore, {ms_sid, 5}, mg_ignore, mg_reg}
};
struct Message svssid_msgtab = {
	"SVSSID", 0, 0, 0, 0,
	{{mr_svssid, 2}, mg_ignore, mg_ignore, mg_ignore, mg_ignore, mg_ignore}
};

mapi_clist_av1 server_clist[] = {
	&server_msgtab, &sid_msgtab, &svssid_msgtab, NULL
};

DECLARE_MODULE_AV2(server, NULL, NULL, server_clist, NULL, NULL, NULL, NULL, server_desc);

/*
 * find_available_sid - locate a free TS6 SID (digit + 2 alphanumerics).
 *
 * Scans all 10x36x36 = 12,960 valid SID values from a randomised start
 * offset to avoid deterministic allocation patterns on repeated conflicts.
 * Warns opers when fewer than 100 slots remain.
 *
 * Returns true and fills sid[4] on success; false when the space is full.
 */
static bool __attribute__((cold))
find_available_sid(char sid[4])
{
	static const char chars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	const int total = 10 * 36 * 36;	/* 12,960 */
	const int start = (int)(op_current_time() % total);

	for (int checked = 0; checked < total; checked++) {
		const int n = (start + checked) % total;
		sid[0] = chars[n / (36 * 36)];
		sid[1] = chars[(n / 36) % 36];
		sid[2] = chars[n % 36];
		sid[3] = '\0';

		if (!find_id(sid)) {
			if (__builtin_expect(checked > total - 100, 0))
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
				    "WARNING: SID space nearly exhausted "
				    "(%d of %d in use)", checked, total);
			return true;
		}
	}

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	    "CRITICAL: all %d SID values are in use — "
	    "cannot assign SID to new server", total);
	return false;
}

/*
 * mr_server - SERVER message handler (pre-registration / direct link).
 *      parv[1] = servername
 *      parv[2] = hopcount
 *      parv[3] = server description
 */
static void __attribute__((cold))
mr_server(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
          struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *const name = parv[1];
	const int hop = atoi(parv[2]);

	char info[REALLEN + 1];
	op_strlcpy(info, parv[3], sizeof(info));

	/* Connecting server must use the name from its C-line. */
	if (IsHandshake(client_p) && irccmp(client_p->name, name)) {
		sendto_realops_snomask(SNO_GENERAL,
		    is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
		    "Server %s has unexpected name %s", client_p->name, name);
		ilog(L_SERVER, "Server %s has unexpected name %s",
		     log_client_name(client_p, SHOW_IP), name);
		exit_client(client_p, client_p, client_p,
		            "Server name mismatch");
		return;
	}

	if (__builtin_expect(!DoesTS(client_p), 0)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s dropped, non-TS server", client_p->name);
		exit_client(client_p, client_p, client_p, "Non-TS server");
		return;
	}

	if (__builtin_expect(bogus_host(name), 0)) {
		exit_client(client_p, client_p, client_p, "Bogus server name");
		return;
	}

	const int ret = check_server(name, client_p);
	switch (ret) {
	case 0:
		/* success — fall through */
		break;

	case -1:
		if (ConfigFileEntry.warn_no_nline)
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Unauthorised server connection attempt from [%s]: "
			    "No entry for servername %s",
			    client_p->sockhost, name);
		ilog(L_SERVER,
		     "Access denied, no connect block for server %s%s",
		     EmptyString(client_p->name) ? name : "",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p,
		            "Invalid servername.");
		return;

	case -2:
		sendto_realops_snomask(SNO_GENERAL,
		    is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
		    "Unauthorised server connection attempt from [%s]: "
		    "Bad credentials for server %s",
		    client_p->sockhost, name);
		ilog(L_SERVER,
		     "Access denied, invalid credentials for server %s%s",
		     EmptyString(client_p->name) ? name : "",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p,
		            "Invalid credentials.");
		return;

	case -3:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Unauthorised server connection attempt from [%s]: "
		    "Invalid host for server %s",
		    client_p->sockhost, name);
		ilog(L_SERVER,
		     "Access denied, invalid host for server %s%s",
		     EmptyString(client_p->name) ? name : "",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p, "Invalid host.");
		return;

	case -4:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Invalid servername %s from [%s]",
		    name, client_p->sockhost);
		ilog(L_SERVER,
		     "Access denied, invalid servername from %s",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p,
		            "Invalid servername.");
		return;

	case -5:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Connection from servername %s requires SSL/TLS but is plaintext",
		    name);
		ilog(L_SERVER,
		     "Access denied, requires SSL/TLS but is plaintext from %s",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p,
		            "Access denied, requires SSL/TLS but is plaintext");
		return;

	case -6:
		if (client_p->certfp) {
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Connection from servername %s has invalid "
			    "certificate fingerprint %s",
			    name, client_p->certfp);
			ilog(L_SERVER,
			     "Access denied, invalid certificate fingerprint "
			     "%s from %s",
			     client_p->certfp,
			     log_client_name(client_p, SHOW_IP));
			exit_client(client_p, client_p, client_p,
			            "Invalid fingerprint.");
		} else {
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Connection from servername %s failed certificate "
			    "validation", name);
			ilog(L_SERVER,
			     "Access denied; certificate validation failed "
			     "for certificate from %s",
			     log_client_name(client_p, SHOW_IP));
			exit_client(client_p, client_p, client_p,
			            "Invalid certificate.");
		}
		return;

	case -7:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Connection from servername %s rejected, "
		    "no more connections allowed in class", name);
		ilog(L_SERVER,
		     "Access denied, no more connections allowed in class "
		     "for %s", log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p,
		            "Access denied, no more connections allowed in class");
		return;

	default:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Connection from servername %s rejected, unknown error %d",
		    name, ret);
		ilog(L_SERVER,
		     "Access denied, unknown error %d for server %s%s", ret,
		     EmptyString(client_p->name) ? name : "",
		     log_client_name(client_p, SHOW_IP));
		exit_client(client_p, client_p, client_p, "Unknown error.");
		return;
	}

	/* Require TS6 on direct links. */
	if (__builtin_expect(!IsCapable(client_p, CAP_TS6), 0)) {
		sendto_realops_snomask(SNO_GENERAL,
		    is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
		    "Link %s dropped, TS6 protocol is required", name);
		exit_client(client_p, client_p, client_p,
		            "Incompatible TS version");
		return;
	}

	/* Enforce any capabilities marked as required in the config. */
	const unsigned int required_mask =
		capability_index_get_required(serv_capindex);
	if (!IsCapable(client_p, required_mask)) {
		const char *const missing = capability_index_list(
			serv_capindex,
			required_mask & ~client_p->localClient->caps);
		sendto_realops_snomask(SNO_GENERAL,
		    is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
		    "Link %s dropped, required CAPABs [%s] are missing",
		    name, missing);
		ilog(L_SERVER,
		     "Link %s%s dropped, required CAPABs [%s] are missing",
		     EmptyString(client_p->name) ? name : "",
		     log_client_name(client_p, SHOW_IP), missing);
		sendto_one(client_p, "ERROR :Missing required CAPABs (%s)",
		           missing);
		exit_client(client_p, client_p, client_p,
		            "Missing required CAPABs");
		return;
	}

	/* Duplicate server name check. */
	struct Client *const dup_p = find_server(NULL, name);
	if (dup_p != NULL) {
		if (dup_p->servptr->flags & FLAGS_SERVICE)
			sendto_one(client_p, "ERROR :Server juped.");
		else {
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Attempt to re-introduce server %s from [%s]",
			    name, client_p->sockhost);
			ilog(L_SERVER,
			     "Attempt to re-introduce server %s from %s",
			     name, log_client_name(client_p, SHOW_IP));
			sendto_one(client_p, "ERROR :Server already exists.");
		}
		exit_client(client_p, client_p, client_p, "Server Exists");
		return;
	}

	/* Duplicate SID check. */
	if (client_p->preClient && !EmptyString(client_p->preClient->id)) {
		struct Client *const sid_dup =
			find_id(client_p->preClient->id);
		if (sid_dup != NULL) {
			sendto_realops_snomask(SNO_GENERAL,
			    is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
			    "Attempt to re-introduce SID %s from %s%s "
			    "(already in use by %s)",
			    client_p->preClient->id,
			    EmptyString(client_p->name) ? name : "",
			    client_p->name, sid_dup->name);
			ilog(L_SERVER,
			     "Attempt to re-introduce SID %s from %s%s "
			     "(already in use by %s)",
			     client_p->preClient->id,
			     EmptyString(client_p->name) ? name : "",
			     log_client_name(client_p, SHOW_IP),
			     sid_dup->name);

			/*
			 * If the remote supports AUTOSID, offer it a free SID
			 * so it can reconnect automatically.
			 */
			if (IsCapable(client_p, CAP_AUTOSID)) {
				char newsid[4];
				if (find_available_sid(newsid)) {
					sendto_one(client_p, "SVSSID :%s",
					           newsid);
					sendto_realops_snomask(SNO_GENERAL,
					    L_ALL,
					    "Assigned SID %s to %s "
					    "(SID %s was in use by %s)",
					    newsid, name,
					    client_p->preClient->id,
					    sid_dup->name);
				}
			}

			sendto_one(client_p, "ERROR :SID already exists.");
			exit_client(client_p, client_p, client_p,
			            "SID Exists");
			return;
		}

		op_strlcpy(client_p->id, client_p->preClient->id,
		           sizeof(client_p->id));
	}

	op_strlcpy(client_p->name, name, sizeof(client_p->name));
	set_server_gecos(client_p, info);
	client_p->hopcount = hop;
	server_estab(client_p);
}

/*
 * ms_server - SERVER handler for servers introducing further servers
 *             (non-TS6 / legacy path).
 *      parv[1] = servername
 *      parv[2] = hopcount
 *      parv[3] = server description
 */
static void __attribute__((hot))
ms_server(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
          struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *const name = parv[1];
	/* Clamp hop count: negative values corrupt routing, values > 64
	 * are implausible and would overflow when forwarded as hopcount+1. */
	int hop = atoi(parv[2]);
	if (hop < 1)   hop = 1;
	if (hop > 64)  hop = 64;

	char info[REALLEN + 1];
	op_strlcpy(info, parv[3], sizeof(info));

	char squitreason[160];

	if (find_server(NULL, name)) {
		ilog(L_SERVER, "Link %s cancelled, server %s already exists",
		     client_p->name, name);
		snprintf(squitreason, sizeof(squitreason),
		         "Server %s already exists", name);
		exit_client(client_p, client_p, &me, squitreason);
		return;
	}

	/*
	 * For dotless server names, resolve any nick collision and check
	 * RESV entries.  Dotted names are exempt from these checks.
	 */
	if (strchr(name, '.') == NULL) {
		if (!server_link_nick_fnc(name)) {
			sendto_one(client_p,
			           "ERROR :Nickname %s already exists!", name);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Link %s cancelled: Server/nick collision on %s "
			    "(remote user)", client_p->name, name);
			ilog(L_SERVER,
			     "Link %s cancelled: Server/nick collision on %s "
			     "(remote user)", client_p->name, name);
			exit_client(client_p, client_p, client_p,
			            "Nick as Server");
			return;
		}

		if (is_builtin_resv(name) || find_nick_resv(name)) {
			sendto_one(client_p,
			           "ERROR :Server name %s is reserved", name);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "Link %s cancelled: Server name %s is reserved",
			    client_p->name, name);
			ilog(L_SERVER,
			     "Link %s cancelled: Server name %s is reserved",
			     client_p->name, name);
			exit_client(client_p, client_p, client_p,
			            "Reserved server name");
			return;
		}
	}

	/* Hub/leaf topology enforcement. */
	int hlined = 0;
	int llined = 0;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, hubleaf_conf_list.head) {
		const struct remote_conf *const hub_p = ptr->data;
		if (match(hub_p->server, client_p->name) &&
		    match(hub_p->host, name)) {
			if (hub_p->flags & CONF_HUB)
				hlined++;
			else
				llined++;
		}
	}

	if (!hlined) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Non-Hub link %s introduced %s.",
		    client_p->name, name);
		ilog(L_SERVER, "Non-Hub link %s introduced %s.",
		     client_p->name, name);
		snprintf(squitreason, sizeof(squitreason),
		         "No matching hub_mask for %s", name);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	if (llined) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s introduced leafed server %s.",
		    client_p->name, name);
		ilog(L_SERVER, "Link %s introduced leafed server %s.",
		     client_p->name, name);
		snprintf(squitreason, sizeof(squitreason),
		         "Matching leaf_mask for %s", name);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	if (strlen(name) > HOSTLEN) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s introduced server with invalid servername %s",
		    client_p->name, name);
		ilog(L_SERVER,
		     "Link %s introduced server with invalid servername %s",
		     client_p->name, name);
		exit_client(NULL, client_p, &me,
		            "Invalid servername introduced.");
		return;
	}

	struct Client *const target_p = make_client(client_p);
	make_server(target_p);
	target_p->hopcount = hop;

	op_strlcpy(target_p->name, name, sizeof(target_p->name));
	set_server_gecos(target_p, info);
	target_p->servptr = source_p;
	SetServer(target_p);

	op_dlinkAddTail(target_p, &target_p->node, &global_client_list);
	op_dlinkAddTailAlloc(target_p, &global_serv_list);
	add_to_client_hash(target_p->name, target_p);
	op_dlinkAdd(target_p, &target_p->lnode,
	             &target_p->servptr->serv->servers);

	target_p->serv->nameinfo = scache_connect(
		target_p->name, target_p->info, IsHidden(target_p));

	sendto_server(client_p, NULL, NOCAPS, NOCAPS,
	              ":%s SERVER %s %d :%s%s",
	              source_p->name, target_p->name,
	              target_p->hopcount + 1,
	              IsHidden(target_p) ? "(H) " : "",
	              target_p->info);

	sendto_realops_snomask(SNO_EXTERNAL, L_ALL,
	    "Server %s being introduced by %s",
	    target_p->name, source_p->name);

	sendto_one(target_p, ":%s PING %s %s",
	           get_id(&me, target_p), me.name, target_p->name);

	hook_data_client hdata = {
		.client = source_p,
		.target = target_p,
	};
	call_hook(h_server_introduced, &hdata);
}

/*
 * ms_sid - TS6 server introduction from a remote server.
 *      parv[1] = servername
 *      parv[2] = hopcount
 *      parv[3] = SID
 *      parv[4] = server description
 */
static void __attribute__((hot))
ms_sid(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
       struct Client *restrict source_p, int parc, const char *parv[])
{
	char squitreason[160];

	/* Duplicate name check. */
	if (find_server(NULL, parv[1]) != NULL) {
		ilog(L_SERVER, "Link %s cancelled, server %s already exists",
		     client_p->name, parv[1]);
		snprintf(squitreason, sizeof(squitreason),
		         "Server %s already exists", parv[1]);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	/* Duplicate SID check. */
	struct Client *const sid_dup = find_id(parv[3]);
	if (sid_dup != NULL) {
		sendto_wallops_flags(UMODE_WALLOP, &me,
		    "Link %s cancelled, SID %s for server %s already in use by %s",
		    client_p->name, parv[3], parv[1], sid_dup->name);
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
		    ":%s WALLOPS :Link %s cancelled, SID %s for server %s "
		    "already in use by %s",
		    me.id, client_p->name, parv[3], parv[1], sid_dup->name);
		ilog(L_SERVER,
		     "Link %s cancelled, SID %s for server %s already in use by %s",
		     client_p->name, parv[3], parv[1], sid_dup->name);
		snprintf(squitreason, sizeof(squitreason),
		         "SID %s for %s already in use by %s",
		         parv[3], parv[1], sid_dup->name);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	/* Validate server name. */
	if (bogus_host(parv[1]) || strlen(parv[1]) > HOSTLEN) {
		sendto_one(client_p, "ERROR :Invalid servername");
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s cancelled, servername %s invalid",
		    client_p->name, parv[1]);
		ilog(L_SERVER, "Link %s cancelled, servername %s invalid",
		     client_p->name, parv[1]);
		exit_client(NULL, client_p, &me, "Bogus server name");
		return;
	}

	/* Validate SID format: one digit followed by two alphanumerics. */
	if (!IsDigit(parv[3][0]) || !IsIdChar(parv[3][1]) ||
	    !IsIdChar(parv[3][2]) || parv[3][3] != '\0') {
		sendto_one(client_p, "ERROR :Invalid SID");
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s cancelled, SID %s invalid",
		    client_p->name, parv[3]);
		ilog(L_SERVER, "Link %s cancelled, SID %s invalid",
		     client_p->name, parv[3]);
		exit_client(NULL, client_p, &me, "Bogus SID");
		return;
	}

	/* Hub/leaf topology enforcement. */
	int hlined = 0;
	int llined = 0;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, hubleaf_conf_list.head) {
		const struct remote_conf *const hub_p = ptr->data;
		if (match(hub_p->server, client_p->name) &&
		    match(hub_p->host, parv[1])) {
			if (hub_p->flags & CONF_HUB)
				hlined++;
			else
				llined++;
		}
	}

	if (!hlined) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Non-Hub link %s introduced %s.",
		    client_p->name, parv[1]);
		ilog(L_SERVER, "Non-Hub link %s introduced %s.",
		     client_p->name, parv[1]);
		snprintf(squitreason, sizeof(squitreason),
		         "No matching hub_mask for %s", parv[1]);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	if (llined) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Link %s introduced leafed server %s.",
		    client_p->name, parv[1]);
		ilog(L_SERVER, "Link %s introduced leafed server %s.",
		     client_p->name, parv[1]);
		snprintf(squitreason, sizeof(squitreason),
		         "Matching leaf_mask for %s", parv[1]);
		exit_client(NULL, client_p, &me, squitreason);
		return;
	}

	struct Client *const target_p = make_client(client_p);
	make_server(target_p);

	op_strlcpy(target_p->name, parv[1], sizeof(target_p->name));
	{
		int h = atoi(parv[2]);
		if (h < 1)  h = 1;
		if (h > 64) h = 64;
		target_p->hopcount = h;
	}
	op_strlcpy(target_p->id, parv[3], sizeof(target_p->id));
	set_server_gecos(target_p, parv[4]);
	target_p->servptr = source_p;
	SetServer(target_p);

	op_dlinkAddTail(target_p, &target_p->node, &global_client_list);
	op_dlinkAddTailAlloc(target_p, &global_serv_list);
	add_to_client_hash(target_p->name, target_p);
	add_to_id_hash(target_p->id, target_p);
	op_dlinkAdd(target_p, &target_p->lnode,
	             &target_p->servptr->serv->servers);

	target_p->serv->nameinfo = scache_connect(
		target_p->name, target_p->info, IsHidden(target_p));

	sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
	              ":%s SID %s %d %s :%s%s",
	              source_p->id, target_p->name,
	              target_p->hopcount + 1, target_p->id,
	              IsHidden(target_p) ? "(H) " : "",
	              target_p->info);

	sendto_realops_snomask(SNO_EXTERNAL, L_ALL,
	    "Server %s being introduced by %s",
	    target_p->name, source_p->name);

	sendto_one(target_p, ":%s PING %s %s",
	           get_id(&me, target_p), me.name,
	           get_id(target_p, target_p));

	hook_data_client hdata = {
		.client = source_p,
		.target = target_p,
	};
	call_hook(h_server_introduced, &hdata);
}

/*
 * set_server_gecos - parse the server description field.
 *
 * Strips an optional leading [IP] token and the "(H)" hidden-server marker,
 * setting the IsHidden flag when found.  Falls back to "(Unknown Location)"
 * when nothing usable remains.
 */
static void
set_server_gecos(struct Client *restrict client_p,
                 const char *restrict info)
{
	if (!info[0]) {
		op_strlcpy(client_p->info, "(Unknown Location)",
		           sizeof(client_p->info));
		return;
	}

	char *s = LOCAL_COPY(info);

	/* Isolate the first whitespace-delimited token. */
	char *p = strchr(s, ' ');
	if (p != NULL)
		*p = '\0';

	/* If it contains ']' it is an [IP] prefix — skip it. */
	if (strchr(s, ']')) {
		s = p ? p + 1 : NULL;
	} else if (p != NULL) {
		/* Restore the space — not an IP prefix. */
		*p = ' ';
	}

	if (s == NULL || *s == '\0') {
		op_strlcpy(client_p->info, "(Unknown Location)",
		           sizeof(client_p->info));
		return;
	}

	/* Check the next token for "(H)". */
	p = strchr(s, ' ');
	if (p != NULL)
		*p = '\0';

	if (!strcmp(s, "(H)")) {
		SetHidden(client_p);
		s = p ? p + 1 : NULL;
	} else if (p != NULL) {
		*p = ' ';
	}

	if (s != NULL && *s != '\0') {
		op_strlcpy(client_p->info, s, sizeof(client_p->info));
		return;
	}

	op_strlcpy(client_p->info, "(Unknown Location)",
	           sizeof(client_p->info));
}

/*
 * bogus_host - return true if host contains invalid characters or no dots.
 */
static bool
bogus_host(const char *restrict host)
{
	int dots = 0;

	for (const char *s = host; *s; s++) {
		if (!IsServChar(*s))
			return true;
		if (*s == '.')
			dots++;
	}

	return dots == 0;
}

/*
 * mr_svssid - SVSSID :<newsid>
 *
 * Sent by a hub to a connecting server when its auto-generated SID conflicts
 * with one already on the network.  Only accepted during the outgoing
 * handshake state; silently ignored otherwise so an inbound rogue cannot
 * hijack our SID.
 *
 * Refused when local clients are already connected (their UIDs embed the
 * current SID and changing it mid-session would corrupt those UIDs).
 */
static void __attribute__((cold))
mr_svssid(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
           struct Client *restrict source_p, int parc, const char *parv[])
{
	/* Only honoured during an outgoing connection handshake. */
	if (!IsHandshake(client_p))
		return;

	if (parc < 2 || EmptyString(parv[1]))
		return;

	const char *const newsid = parv[1];

	/* Validate SID format: digit then two alphanumerics, exactly 3 chars. */
	if (!IsDigit(newsid[0]) || !IsIdChar(newsid[1]) ||
	    !IsIdChar(newsid[2]) || newsid[3] != '\0') {
		ilog(L_SERVER,
		     "SVSSID: invalid SID format '%s' from %s",
		     newsid, log_client_name(client_p, SHOW_IP));
		return;
	}

	/* Reject if the offered SID is still in use (hub misconfigured). */
	if (find_id(newsid) != NULL) {
		ilog(L_SERVER,
		     "SVSSID: assigned SID %s is still in use — ignoring (from %s)",
		     newsid, log_client_name(client_p, SHOW_IP));
		return;
	}

	/* Refuse when local clients are present — their UIDs depend on our SID. */
	if (op_dlink_list_length(&lclient_list) > 0) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Cannot adopt hub-assigned SID %s: %lu local client(s) "
		    "already connected (current SID %s) — set "
		    "sid = \"%s\"; in serverinfo{} to resolve",
		    newsid,
		    (unsigned long)op_dlink_list_length(&lclient_list),
		    me.id, newsid);
		ilog(L_SERVER,
		     "SVSSID: refusing SID change %s -> %s: %lu local clients present",
		     me.id, newsid,
		     (unsigned long)op_dlink_list_length(&lclient_list));
		return;
	}

	char oldsid[4];
	op_strlcpy(oldsid, me.id, sizeof(oldsid));

	del_from_id_hash(me.id, &me);
	op_strlcpy(me.id, newsid, sizeof(me.id));
	op_strlcpy(ServerInfo.sid, newsid, sizeof(ServerInfo.sid));
	add_to_id_hash(me.id, &me);

	/* Reset the UID counter so new UIDs use the correct SID prefix. */
	init_uid();

	inotice("SID changed from %s to hub-assigned %s (via %s) — reconnecting",
	        oldsid, newsid, client_p->name);
	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	    "SID changed from %s to hub-assigned %s (assigned by %s)",
	    oldsid, newsid, client_p->name);
}
