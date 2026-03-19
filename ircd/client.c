/*
 * ophion: next-generation ircd.
 * client.c: Client lifecycle, exit handling, and utility functions.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 ircd-ratbox development team
 * Copyright (C) 2007      William Pitcock
 * Copyright (C) 2025      ophion development team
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "stdinc.h"
#include "defaults.h"

#include "client.h"
#include "class.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "packet.h"
#include "authproc.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "logger.h"
#include "s_serv.h"
#include "s_stats.h"
#include "send.h"
#include "whowas.h"
#include "s_user.h"
#include "hostmask.h"
#include "listener.h"
#include "hook.h"
#include "msg.h"
#include "monitor.h"
#include "reject.h"
#include "scache.h"
#include "op_dictionary.h"
#include "sslproc.h"
#include "wsproc.h"
#include "s_assert.h"
#include "propertyset.h"
#include "chmode.h"
#include "zstd_link.h"
#include "msgpack_link.h"

/* -------------------------------------------------------------------------
 * Module-level state
 * ---------------------------------------------------------------------- */

static void check_pings_list(op_dlink_list *list);
static void check_unknowns_list(op_dlink_list *list);
static void free_exited_clients(void *unused);
static void exit_aborted_clients(void *unused);

static int exit_remote_client(struct Client *, struct Client *, struct Client *, const char *);
static int exit_remote_server(struct Client *, struct Client *, struct Client *, const char *);
static int exit_local_client(struct Client *, struct Client *, struct Client *, const char *);
static int exit_unknown_client(struct Client *, struct Client *, struct Client *, const char *);
static int exit_local_server(struct Client *, struct Client *, struct Client *, const char *);
static int qs_server(struct Client *, struct Client *, struct Client *, const char *);

static EVH check_pings;

static op_bh *client_heap  = NULL;
static op_bh *lclient_heap = NULL;
static op_bh *pclient_heap = NULL;
static op_bh *user_heap    = NULL;
static op_bh *away_heap    = NULL;

static char     current_uid[IDLEN];
static uint32_t current_connid = 0;
static int      uid_flipped    = 0;

op_dictionary *nd_dict = NULL;

op_dlink_list dead_list;
#ifdef DEBUG_EXITED_CLIENTS
static op_dlink_list dead_remote_list;
#endif

struct abort_client {
	op_dlink_node  node;
	struct Client *client;
	char           notice[REASONLEN];
};

static op_dlink_list abort_list;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

void
init_client(void)
{
	client_heap  = op_bh_create(sizeof(struct Client),   CLIENT_HEAP_SIZE,  "client_heap");
	lclient_heap = op_bh_create(sizeof(struct LocalUser), LCLIENT_HEAP_SIZE, "lclient_heap");
	pclient_heap = op_bh_create(sizeof(struct PreClient), PCLIENT_HEAP_SIZE, "pclient_heap");
	user_heap    = op_bh_create(sizeof(struct User),      USER_HEAP_SIZE,    "user_heap");
	away_heap    = op_bh_create(AWAYLEN,                  AWAY_HEAP_SIZE,    "away_heap");

	op_event_addish("check_pings",          check_pings,          NULL, 30);
	op_event_addish("free_exited_clients",  &free_exited_clients, NULL,  4);
	op_event_addish("exit_aborted_clients", exit_aborted_clients, NULL,  1);
	op_event_add("flood_recalc",            flood_recalc,         NULL,  1);

	nd_dict = op_dictionary_create("nickdelay", irccmp_dcf);
}

/* -------------------------------------------------------------------------
 * Connection-ID management
 * ---------------------------------------------------------------------- */

uint32_t
connid_get(struct Client *client_p)
{
	s_assert(MyConnect(client_p));
	if (!MyConnect(client_p))
		return 0;

	/* Walk until we find an unused ID; skip 0 since it is reserved.
	 * Pre-increment before the hash lookup; if wrapping to 0 skip it
	 * immediately so we never test or assign connid 0. */
	do {
		if (++current_connid == 0)
			++current_connid;
	} while (find_cli_connid_hash(current_connid) != NULL);

	add_to_cli_connid_hash(client_p, current_connid);
	op_dlinkAddAlloc(OP_UINT_TO_POINTER(current_connid),
			 &client_p->localClient->connids);
	return current_connid;
}

void
connid_put(uint32_t id)
{
	s_assert(id != 0);
	if (id == 0)
		return;

	struct Client *client_p = find_cli_connid_hash(id);
	if (client_p == NULL)
		return;

	del_from_cli_connid_hash(id);
	op_dlinkFindDestroy(OP_UINT_TO_POINTER(id), &client_p->localClient->connids);
}

void
client_release_connids(struct Client *client_p)
{
	op_dlink_node *ptr, *ptr2;

	if (client_p->localClient->connids.head)
		s_assert(MyConnect(client_p));

	if (!MyConnect(client_p))
		return;

	OP_DLINK_FOREACH_SAFE(ptr, ptr2, client_p->localClient->connids.head)
		connid_put(OP_POINTER_TO_UINT(ptr->data));
}

/* -------------------------------------------------------------------------
 * Client allocation / deallocation
 * ---------------------------------------------------------------------- */

struct Client *
make_client(struct Client *from)
{
	struct Client *client_p = op_bh_alloc(client_heap);
	memset(client_p, 0, sizeof *client_p);

	if (from == NULL)
	{
		/* Local client: allocate full per-connection state. */
		client_p->from = client_p;

		struct LocalUser *lc = op_bh_alloc(lclient_heap);
		memset(lc, 0, sizeof *lc);
		SetMyConnect(client_p);
		client_p->localClient = lc;
		lc->lasttime = lc->firsttime = op_current_time();

		struct PreClient *pc = op_bh_alloc(pclient_heap);
		memset(pc, 0, sizeof *pc);
		client_p->preClient = pc;
		op_dlinkAdd(client_p, &lc->tnode, &unknown_list);
	}
	else
	{
		client_p->localClient = NULL;
		client_p->preClient   = NULL;
		client_p->from        = from;
	}

	SetUnknown(client_p);
	op_strlcpy(client_p->username, "unknown", sizeof(client_p->username));
	return client_p;
}

void
free_pre_client(struct Client *client_p)
{
	s_assert(client_p != NULL);
	if (client_p->preClient == NULL)
		return;

	s_assert(client_p->preClient->auth.cid == 0);
	op_free(client_p->preClient->auth.data);
	op_free(client_p->preClient->auth.reason);
	op_bh_free(pclient_heap, client_p->preClient);
	client_p->preClient = NULL;
}

static void
free_local_client(struct Client *client_p)
{
	s_assert(client_p != NULL);
	s_assert(&me != client_p);
	if (client_p->localClient == NULL)
		return;

	struct LocalUser *lc = client_p->localClient;

	if (lc->listener)
	{
		s_assert(0 < lc->listener->ref_count);
		if (0 == --lc->listener->ref_count && !lc->listener->active)
			free_listener(lc->listener);
		lc->listener = NULL;
	}

	client_release_connids(client_p);

	if (lc->F != NULL)
		op_close(lc->F);

	if (lc->passwd)
	{
		memset(lc->passwd, 0, strlen(lc->passwd) + 1);
		op_free(lc->passwd);
	}

	op_free(lc->auth_user);
	op_free(lc->challenge);
	op_free(lc->fullcaps);
	op_free(lc->mangledhost);

	if (IsSSL(client_p))
		ssld_decrement_clicount(lc->ssl_ctl);
	op_free(lc->cipher_string);
	for (int i = 0; i < CERTFP_IDX_COUNT; i++)
		op_free(lc->certfps[i]);

#ifdef HAVE_LIBZSTD
	zstd_link_free(client_p);
#endif
	msgpack_link_free(client_p);

	if (lc->ws_ctl != NULL)
		wsockd_decrement_clicount(lc->ws_ctl);

	op_bh_free(lclient_heap, lc);
	client_p->localClient = NULL;
}

static void
free_client(struct Client *client_p)
{
	s_assert(client_p != NULL);
	s_assert(&me != client_p);
	free_local_client(client_p);
	free_pre_client(client_p);
	op_free(client_p->certfp);
	op_bh_free(client_heap, client_p);
}

/* -------------------------------------------------------------------------
 * Ping / timeout checking
 * ---------------------------------------------------------------------- */

static void
check_pings(void *notused)
{
	check_pings_list(&lclient_list);
	check_pings_list(&serv_list);
	check_unknowns_list(&unknown_list);
}

static void
check_pings_list(op_dlink_list *list)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, list->head)
	{
		struct Client *client_p = ptr->data;

		if (!MyConnect(client_p) || IsDead(client_p))
			continue;
		if (client_p->localClient == NULL)
			continue;
		/* Service clients (e.g. Discord phantoms) have no real socket and
		 * can never respond to PING.  Skip them entirely so they do not
		 * accumulate a ping-timeout and generate spurious QUIT noise. */
		if ((client_p->flags & FLAGS_SERVICE) && client_p->localClient->F == NULL)
			continue;

		int ping = get_client_ping(client_p);
		time_t idle = op_current_time() - client_p->localClient->lasttime;

		if (ping >= idle)
			continue;

		if (idle >= 2 * ping && (client_p->flags & FLAGS_PINGSENT))
		{
			/* Timed out. */
			if (IsServer(client_p))
			{
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
					"No response from %s, closing link",
					client_p->name);
				ilog(L_SERVER, "No response from %s, closing link",
					log_client_name(client_p, HIDE_IP));
			}
			char scratch[32];
			snprintf(scratch, sizeof scratch,
				"Ping timeout: %d seconds", (int)idle);
			exit_client(client_p, client_p, &me, scratch);
		}
		else if ((client_p->flags & FLAGS_PINGSENT) == 0)
		{
			client_p->flags |= FLAGS_PINGSENT;
			/* Back-date lasttime so the 2*ping window starts now. */
			client_p->localClient->lasttime = op_current_time() - ping;
			sendto_one(client_p, "PING :%s", me.name);
		}
	}
}

static void
check_unknowns_list(op_dlink_list *list)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, list->head)
	{
		struct Client *client_p = ptr->data;

		if (IsDead(client_p) || IsClosing(client_p))
			continue;

		/* Still waiting on authd. */
		if (client_p->preClient != NULL && client_p->preClient->auth.cid != 0)
			continue;

		int timeout = ConfigFileEntry.connect_timeout;
		if ((op_current_time() - client_p->localClient->firsttime) > timeout)
		{
			if (IsAnyServer(client_p))
			{
				sendto_realops_snomask(SNO_GENERAL,
					is_remote_connect(client_p) ? L_NETWIDE : L_ALL,
					"No response from %s, closing link",
					client_p->name);
				ilog(L_SERVER, "No response from %s, closing link",
					log_client_name(client_p, HIDE_IP));
			}
			exit_client(client_p, client_p, &me, "Connection timed out");
		}
	}
}

/* -------------------------------------------------------------------------
 * Ban / line enforcement
 * ---------------------------------------------------------------------- */

void
notify_banned_client(struct Client *client_p, struct ConfItem *aconf, int ban)
{
	static const char conn_closed[] = "Connection closed";
	static const char d_lined[]     = "D-lined";
	static const char k_lined[]     = "K-lined";

	const char *reason;
	const char *exit_reason = conn_closed;

	if (ConfigFileEntry.kline_with_reason)
	{
		reason      = get_user_ban_reason(aconf);
		exit_reason = reason;
	}
	else
	{
		reason = aconf->status == D_LINED ? d_lined : k_lined;
	}

	if (ban == D_LINED && !IsPerson(client_p))
		sendto_one(client_p, "NOTICE DLINE :*** You have been D-lined");
	else
		sendto_one(client_p, form_str(ERR_YOUREBANNEDCREEP),
			   me.name, client_p->name, reason);

	exit_client(client_p, client_p, &me,
		EmptyString(ConfigFileEntry.kline_reason) ?
		exit_reason : ConfigFileEntry.kline_reason);
}

void
check_banned_lines(void)
{
	check_dlines();
	check_klines();
	check_xlines();
}

void
check_klines(void)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head)
	{
		struct Client   *client_p = ptr->data;
		struct ConfItem *aconf;

		if (IsMe(client_p) || !IsPerson(client_p))
			continue;
		if ((aconf = find_kline(client_p)) == NULL)
			continue;

		if (IsExemptKline(client_p))
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"KLINE over-ruled for %s, client is kline_exempt [%s@%s]",
				get_client_name(client_p, HIDE_IP),
				aconf->user, aconf->host);
			continue;
		}

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"KLINE active for %s", get_client_name(client_p, HIDE_IP));
		notify_banned_client(client_p, aconf, K_LINED);
	}
}

void
check_one_kline(struct ConfItem *kline)
{
	op_dlink_node *ptr, *next_ptr;
	int masktype, bits;
	struct op_sockaddr_storage sockaddr;
	struct sockaddr_in ip4;

	masktype = parse_netmask(kline->host, (struct sockaddr_storage *)&sockaddr, &bits);

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head)
	{
		struct Client *client_p = ptr->data;
		int matched = 0;

		if (IsMe(client_p) || !IsPerson(client_p))
			continue;
		if (!match(kline->user, client_p->username))
			continue;

		switch (masktype) {
		case HM_IPV4:
		case HM_IPV6:
			if (IsConfDoSpoofIp(client_p->localClient->att_conf) &&
			    IsConfKlineSpoof(client_p->localClient->att_conf))
				continue;
			if (client_p->localClient->ip.ss_family == AF_INET6 &&
			    sockaddr.ss_family == AF_INET &&
			    op_ipv4_from_ipv6((struct sockaddr_in6 *)&client_p->localClient->ip, &ip4) &&
			    comp_with_mask_sock((struct sockaddr *)&ip4, (struct sockaddr *)&sockaddr, bits))
				matched = 1;
			else if (client_p->localClient->ip.ss_family == sockaddr.ss_family &&
				 comp_with_mask_sock((struct sockaddr *)&client_p->localClient->ip,
						     (struct sockaddr *)&sockaddr, bits))
				matched = 1;
			break;
		case HM_HOST:
			if (match(kline->host, client_p->orighost))
				matched = 1;
			if (IsConfDoSpoofIp(client_p->localClient->att_conf) &&
			    IsConfKlineSpoof(client_p->localClient->att_conf))
				continue;
			if (match(kline->host, client_p->sockhost))
				matched = 1;
			break;
		}

		if (!matched)
			continue;

		if (IsExemptKline(client_p))
		{
			sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
				"KLINE over-ruled for %s, client is kline_exempt [%s@%s]",
				get_client_name(client_p, HIDE_IP),
				kline->user, kline->host);
			continue;
		}

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"KLINE active for %s", get_client_name(client_p, HIDE_IP));
		notify_banned_client(client_p, kline, K_LINED);
	}
}

void
check_dlines(void)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head)
	{
		struct Client   *client_p = ptr->data;
		struct ConfItem *aconf;

		if (IsMe(client_p))
			continue;

		aconf = find_dline((struct sockaddr *)&client_p->localClient->ip,
				   GET_SS_FAMILY(&client_p->localClient->ip));
		if (aconf == NULL || (aconf->status & CONF_EXEMPTDLINE))
			continue;

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"DLINE active for %s", get_client_name(client_p, HIDE_IP));
		notify_banned_client(client_p, aconf, D_LINED);
	}

	/* D-lines also apply to unknown (unregistered) clients. */
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, unknown_list.head)
	{
		struct Client   *client_p = ptr->data;
		struct ConfItem *aconf;

		aconf = find_dline((struct sockaddr *)&client_p->localClient->ip,
				   GET_SS_FAMILY(&client_p->localClient->ip));
		if (aconf == NULL || (aconf->status & CONF_EXEMPTDLINE))
			continue;

		notify_banned_client(client_p, aconf, D_LINED);
	}
}

void
check_xlines(void)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head)
	{
		struct Client   *client_p = ptr->data;
		struct ConfItem *aconf;

		if (IsMe(client_p) || !IsPerson(client_p))
			continue;
		if ((aconf = find_xline(client_p->info, 1)) == NULL)
			continue;

		if (IsExemptKline(client_p))
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"XLINE over-ruled for %s, client is kline_exempt [%s]",
				get_client_name(client_p, HIDE_IP), aconf->host);
			continue;
		}

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"XLINE active for %s", get_client_name(client_p, HIDE_IP));
		exit_client(client_p, client_p, &me, "Bad user info");
	}
}

/* -------------------------------------------------------------------------
 * Forced nick-change (RESV / server-link collision)
 * ---------------------------------------------------------------------- */

void
resv_nick_fnc(const char *mask, const char *reason, int temp_time)
{
	op_dlink_node *ptr, *next_ptr;

	if (!ConfigFileEntry.resv_fnc)
		return;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, lclient_list.head)
	{
		struct Client *client_p = ptr->data;
		struct Client *target_p;

		if (IsMe(client_p) || !IsPerson(client_p) || IsExemptResv(client_p))
			continue;
		if (IsDigit(client_p->name[0]))
			continue;
		if (!match_esc(mask, client_p->name))
			continue;

		const char *nick = client_p->id;

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"RESV forced nick change for %s!%s@%s to %s; nick matched [%s] (%s)",
			client_p->name, client_p->username, client_p->host,
			nick, mask, reason);
		sendto_realops_snomask(SNO_NCHANGE, L_ALL,
			"Nick change: From %s to %s [%s@%s]",
			client_p->name, nick, client_p->username, client_p->host);

		if (temp_time > 0)
			sendto_one_notice(client_p,
				":*** Nick %s is temporarily unavailable on this server.",
				client_p->name);
		else
			sendto_one_notice(client_p,
				":*** Nick %s is no longer available on this server.",
				client_p->name);

		client_p->tsinfo = op_current_time();
		whowas_add_history(client_p, 1);
		monitor_signoff(client_p);
		invalidate_bancache_user(client_p);

		sendto_common_channels_local(client_p, NOCAPS, NOCAPS,
			":%s!%s@%s NICK :%s",
			client_p->name, client_p->username, client_p->host, nick);
		sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
			":%s NICK %s :%ld", use_id(client_p), nick, (long)client_p->tsinfo);

		del_from_client_hash(client_p->name, client_p);
		op_strlcpy(client_p->name, nick, sizeof(client_p->name));
		add_to_client_hash(nick, client_p);
		monitor_signon(client_p);

		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, client_p->on_allow_list.head)
		{
			target_p = ptr->data;
			op_dlinkFindDestroy(client_p, &target_p->localClient->allow_list);
			op_dlinkDestroy(ptr, &client_p->on_allow_list);
		}

		char note[NICKLEN + 10];
		snprintf(note, sizeof note, "Nick: %s", nick);
		op_note(client_p->localClient->F, note);
	}
}

bool
server_link_nick_fnc(const char *server_name)
{
	struct Client *victim = find_named_person(server_name);
	if (victim == NULL)
		return true;   /* no conflict */
	if (!MyConnect(victim))
		return false;  /* remote user — caller should reject the link */

	/* Try nick_, nick__, nick___ then Guest<UID-tail>. */
	char new_nick[NICKLEN + 1];
	bool found = false;

	op_strlcpy(new_nick, server_name, sizeof new_nick);
	for (int attempt = 0; attempt < 3; attempt++)
	{
		size_t len = strlen(new_nick);
		if (len + 1 < sizeof new_nick)
		{
			new_nick[len]     = '_';
			new_nick[len + 1] = '\0';
			if (find_named_client(new_nick) == NULL)
			{
				found = true;
				break;
			}
		}
	}

	if (!found)
	{
		const char *id     = victim->id;
		size_t      idlen  = strlen(id);
		const char *tail   = idlen >= 4 ? id + idlen - 4 : id;
		snprintf(new_nick, sizeof new_nick, "Guest%s", tail);
		if (find_named_client(new_nick) != NULL)
			op_strlcpy(new_nick, victim->id, sizeof new_nick);
	}

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
		"Server %s linking: forcing nick change for %s!%s@%s to %s",
		server_name, victim->name, victim->username, victim->host, new_nick);

	sendto_one_notice(victim,
		":*** Your nickname \002%s\002 conflicts with the name of a server "
		"that is linking to the network. You have been renamed to \002%s\002.",
		victim->name, new_nick);

	victim->tsinfo = op_current_time();
	whowas_add_history(victim, 1);
	monitor_signoff(victim);
	invalidate_bancache_user(victim);

	sendto_common_channels_local(victim, NOCAPS, NOCAPS,
		":%s!%s@%s NICK :%s",
		victim->name, victim->username, victim->host, new_nick);
	sendto_server(victim, NULL, CAP_TS6, NOCAPS,
		":%s NICK %s :%ld", use_id(victim), new_nick, (long)victim->tsinfo);

	del_from_client_hash(victim->name, victim);
	op_strlcpy(victim->name, new_nick, sizeof victim->name);
	add_to_client_hash(new_nick, victim);
	monitor_signon(victim);

	char note[NICKLEN + 10];
	snprintf(note, sizeof note, "Nick: %s", new_nick);
	op_note(victim->localClient->F, note);

	return true;
}

/* -------------------------------------------------------------------------
 * Client name formatting
 *
 * NOTE: Both functions return a pointer to a module-static buffer.
 *       Callers must use the result before the next call to either function.
 * ---------------------------------------------------------------------- */

const char *
get_client_name(struct Client *client_p, int showip)
{
	static char nbuf[HOSTLEN * 2 + USERLEN + 5];

	s_assert(client_p != NULL);
	if (client_p == NULL)
		return NULL;

	if (!MyConnect(client_p))
		return client_p->name;

	if (!irccmp(client_p->name, client_p->host))
		return client_p->name;

	if (ConfigFileEntry.hide_spoof_ips && showip == SHOW_IP && IsIPSpoof(client_p))
		showip = MASK_IP;
	if (IsAnyServer(client_p))
		showip = MASK_IP;

	switch (showip) {
	case SHOW_IP:
		snprintf(nbuf, sizeof nbuf, "%s[%s@%s]",
			client_p->name, client_p->username, client_p->sockhost);
		break;
	case MASK_IP:
		snprintf(nbuf, sizeof nbuf, "%s[%s@255.255.255.255]",
			client_p->name, client_p->username);
		break;
	default:
		snprintf(nbuf, sizeof nbuf, "%s[%s@%s]",
			client_p->name, client_p->username, client_p->host);
		break;
	}
	return nbuf;
}

const char *
log_client_name(struct Client *target_p, int showip)
{
	static char nbuf[HOSTLEN * 2 + USERLEN + 5];

	if (target_p == NULL)
		return NULL;

	if (!MyConnect(target_p))
		return target_p->name;

	if (irccmp(target_p->name, target_p->host) == 0)
		return target_p->name;

	switch (showip) {
	case SHOW_IP:
		snprintf(nbuf, sizeof nbuf, "%s[%s@%s]",
			target_p->name, target_p->username, target_p->sockhost);
		break;
	default:
		snprintf(nbuf, sizeof nbuf, "%s[%s@%s]",
			target_p->name, target_p->username, target_p->host);
		break;
	}
	return nbuf;
}

/* -------------------------------------------------------------------------
 * IP visibility predicates
 * ---------------------------------------------------------------------- */

int
show_ip(struct Client *source_p, struct Client *target_p)
{
	if (IsAnyServer(target_p))
		return 0;

	if (IsIPSpoof(target_p))
	{
		/* source_p == NULL means a local-oper-only message. */
		if (!ConfigFileEntry.hide_spoof_ips &&
		    (source_p == NULL ||
		     (MyConnect(source_p) && HasPrivilege(source_p, "auspex"))))
			return 1;
		return 0;
	}

	if (IsDynSpoof(target_p) &&
	    source_p != NULL && !HasPrivilege(source_p, "auspex"))
		return 0;

	return 1;
}

int
show_ip_conf(struct ConfItem *aconf, struct Client *source_p)
{
	if (IsConfDoSpoofIp(aconf))
	{
		if (!ConfigFileEntry.hide_spoof_ips && MyOper(source_p))
			return 1;
		return 0;
	}
	return 1;
}

int
show_ip_whowas(struct Whowas *whowas, struct Client *source_p)
{
	if ((whowas->flags & WHOWAS_IP_SPOOFING) &&
	    (ConfigFileEntry.hide_spoof_ips || !MyOper(source_p)))
		return 0;
	if ((whowas->flags & WHOWAS_DYNSPOOF) && !IsOper(source_p))
		return 0;
	return 1;
}

/* -------------------------------------------------------------------------
 * Remote-connect detection
 * ---------------------------------------------------------------------- */

int
is_remote_connect(struct Client *client_p)
{
	if (client_p->serv == NULL)
		return 0;
	struct Client *oper = find_named_person(client_p->serv->by);
	return oper != NULL && IsOper(oper) && !MyConnect(oper);
}

/* -------------------------------------------------------------------------
 * Client lookup
 * ---------------------------------------------------------------------- */

struct Client *
find_person(const char *name)
{
	struct Client *c = find_client(name);
	return (c && IsPerson(c)) ? c : NULL;
}

struct Client *
find_named_person(const char *name)
{
	struct Client *c = find_named_client(name);
	return (c && IsPerson(c)) ? c : NULL;
}

struct Client *
find_chasing(struct Client *source_p, const char *user, int *chasing)
{
	struct Client *who = MyClient(source_p) ?
		find_named_person(user) : find_person(user);

	if (chasing)
		*chasing = 0;

	if (who || IsDigit(*user))
		return who;

	if (!(who = whowas_get_history(user, (long)KILLCHASETIMELIMIT)))
	{
		sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				   form_str(ERR_NOSUCHNICK), user);
		return NULL;
	}

	if (chasing)
		*chasing = 1;
	return who;
}

/* -------------------------------------------------------------------------
 * Nick-name validation
 * ---------------------------------------------------------------------- */

int
clean_nick(const char *nick, int loc_client, int allow_utf8)
{
	int len = 0;

	if (nick == NULL || *nick == '-' || *nick == '\0')
		return 0;
	if (loc_client && IsDigit(*nick))
		return 0;

	for (; *nick; nick++)
	{
		len++;
		if (!IsNickChar(*nick))
		{
			if (allow_utf8 && (unsigned char)*nick >= 0x80)
				continue;
			return 0;
		}
	}

	if (len >= NICKLEN && (unsigned int)len >= ConfigFileEntry.nicklen)
		return 0;

	return 1;
}

/* -------------------------------------------------------------------------
 * User / server structure management
 * ---------------------------------------------------------------------- */

struct User *
make_user(struct Client *client_p)
{
	if (!client_p->user)
	{
		client_p->user = op_bh_alloc(user_heap);
		client_p->user->refcnt = 1;
	}
	return client_p->user;
}

struct Server *
make_server(struct Client *client_p)
{
	if (!client_p->serv)
		client_p->serv = op_malloc(sizeof(struct Server));
	return client_p->serv;
}

void
free_user(struct User *user, struct Client *client_p)
{
	free_away(client_p);

	if (--user->refcnt > 0)
		return;

	if (user->away)
		op_free((char *)user->away);
	op_free(user->opername);
	if (user->privset)
		privilegeset_unref(user->privset);

	propertyset_clear(&user->prop_list);

	if (user->refcnt < 0 || user->invited.head || user->channel.head)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"* %p user (%s!%s@%s) %p %p %p %lu %d *",
			client_p,
			client_p ? client_p->name : "<noname>",
			client_p->username,
			client_p->host,
			user,
			user->invited.head,
			user->channel.head,
			op_dlink_list_length(&user->channel),
			user->refcnt);
		s_assert(!user->refcnt);
		s_assert(!user->invited.head);
		s_assert(!user->channel.head);
	}

	op_bh_free(user_heap, user);
}

void
allocate_away(struct Client *client_p)
{
	if (client_p->user->away == NULL)
		client_p->user->away = op_bh_alloc(away_heap);
}

void
free_away(struct Client *client_p)
{
	if (client_p->user != NULL && client_p->user->away != NULL)
	{
		op_bh_free(away_heap, client_p->user->away);
		client_p->user->away = NULL;
	}
}

/* -------------------------------------------------------------------------
 * Caller-ID accept list
 * ---------------------------------------------------------------------- */

void
del_all_accepts(struct Client *client_p)
{
	op_dlink_node *ptr, *next_ptr;
	struct Client *target_p;

	if (MyClient(client_p) && client_p->localClient->allow_list.head)
	{
		OP_DLINK_FOREACH_SAFE(ptr, next_ptr, client_p->localClient->allow_list.head)
		{
			target_p = ptr->data;
			op_dlinkFindDestroy(client_p, &target_p->on_allow_list);
			op_dlinkDestroy(ptr, &client_p->localClient->allow_list);
		}
	}

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, client_p->on_allow_list.head)
	{
		target_p = ptr->data;
		op_dlinkFindDestroy(client_p, &target_p->localClient->allow_list);
		op_dlinkDestroy(ptr, &client_p->on_allow_list);
	}
}

/* -------------------------------------------------------------------------
 * UID generation
 * ---------------------------------------------------------------------- */

void
init_uid(void)
{
	for (int i = 0; i < 3; i++)
		current_uid[i] = me.id[i];
	for (int i = 3; i < 9; i++)
		current_uid[i] = 'A';
	current_uid[9] = '\0';
	uid_flipped = 0;
}

char *
generate_uid(void)
{
	int i;

uid_restart:
	for (i = 8; i > 3; i--)
	{
		if (current_uid[i] == 'Z')
		{
			current_uid[i] = '0';
			goto out;
		}
		else if (current_uid[i] != '9')
		{
			current_uid[i]++;
			goto out;
		}
		else
			current_uid[i] = 'A';
	}

	if (current_uid[3] == 'Z')
	{
		current_uid[i] = 'A';
		uid_flipped = 1;
	}
	else
		current_uid[i]++;
out:
	if (op_unlikely(uid_flipped) && find_id(current_uid) != NULL)
		goto uid_restart;

	return current_uid;
}

/* -------------------------------------------------------------------------
 * Memory accounting
 * ---------------------------------------------------------------------- */

void
count_local_client_memory(size_t *count, size_t *local_client_memory_used)
{
	size_t lusage;
	op_bh_usage(lclient_heap, count, NULL, &lusage, NULL);
	*local_client_memory_used = lusage + *count * (sizeof(void *) + sizeof(struct Client));
}

void
count_remote_client_memory(size_t *count, size_t *remote_client_memory_used)
{
	size_t lcount, rcount;
	op_bh_usage(lclient_heap, &lcount, NULL, NULL, NULL);
	op_bh_usage(client_heap,  &rcount, NULL, NULL, NULL);
	*count = rcount - lcount;
	*remote_client_memory_used = *count * (sizeof(void *) + sizeof(struct Client));
}

/* -------------------------------------------------------------------------
 * Client exit helpers
 * ---------------------------------------------------------------------- */

static void
update_client_exit_stats(struct Client *client_p)
{
	if (IsServer(client_p))
	{
		sendto_realops_snomask(SNO_EXTERNAL, L_ALL,
			"Server %s split from %s",
			client_p->name, client_p->servptr->name);
	}
	else if (IsClient(client_p))
	{
		--Count.total;
		if (IsOper(client_p))
			--Count.oper;
		if (IsInvisible(client_p))
			--Count.invisi;
	}

}

static void
release_client_state(struct Client *client_p)
{
	if (client_p->user != NULL)
	{
		free_user(client_p->user, client_p);
		client_p->user = NULL;
	}

	if (client_p->serv)
	{
		if (client_p->serv->user != NULL)
		{
			free_user(client_p->serv->user, client_p);
			client_p->serv->user = NULL;
		}
		op_free(client_p->serv->fullcaps);
		client_p->serv->fullcaps = NULL;
		op_free(client_p->serv);
		client_p->serv = NULL;
	}
}

static void
remove_client_from_list(struct Client *client_p)
{
	s_assert(client_p != NULL);
	if (client_p == NULL)
		return;

	/* Clients added with make_client() are placed on unknown_list first.
	 * If they exit before being moved to global_client_list the node
	 * pointers will both be NULL — skip the delete safely. */
	if (client_p->node.prev == NULL && client_p->node.next == NULL)
		return;

	op_dlinkDelete(&client_p->node, &global_client_list);
	update_client_exit_stats(client_p);
}

/* -------------------------------------------------------------------------
 * Dead-client reaping
 * ---------------------------------------------------------------------- */

static void
free_exited_clients(void *unused)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, dead_list.head)
	{
		struct Client *target_p = ptr->data;

#ifdef DEBUG_EXITED_CLIENTS
		{
			op_dlink_node *aptr;
			int found = 0;

			OP_DLINK_FOREACH(aptr, abort_list.head)
			{
				struct abort_client *abt = aptr->data;
				if (abt->client == target_p)
				{
					s_assert(0);
					sendto_realops_snomask(SNO_GENERAL, L_ALL,
						"On abort_list: %s stat: %u flags: %llu handler: %c",
						target_p->name,
						(unsigned int)target_p->status,
						(unsigned long long)target_p->flags,
						target_p->handler);
					sendto_realops_snomask(SNO_GENERAL, L_ALL,
						"Please report this to the ophion developers!");
					found++;
				}
			}
			if (found)
			{
				op_dlinkDestroy(ptr, &dead_list);
				continue;
			}
		}
#endif

		if (ptr->data == NULL)
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Warning: null client on dead_list!");
			op_dlinkDestroy(ptr, &dead_list);
			continue;
		}

		release_client_state(target_p);
		free_client(target_p);
		op_dlinkDestroy(ptr, &dead_list);
	}

#ifdef DEBUG_EXITED_CLIENTS
	OP_DLINK_FOREACH_SAFE(ptr, next, dead_remote_list.head)
	{
		struct Client *target_p = ptr->data;

		if (ptr->data == NULL)
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Warning: null client on dead_remote_list!");
			op_dlinkDestroy(ptr, &dead_remote_list);
			continue;
		}

		release_client_state(target_p);
		free_client(target_p);
		op_dlinkDestroy(ptr, &dead_remote_list);
	}
#endif
}

void
exit_aborted_clients(void *unused)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, abort_list.head)
	{
		struct abort_client *abt = ptr->data;

#ifdef DEBUG_EXITED_CLIENTS
		if (op_dlinkFind(abt->client, &dead_list))
		{
			s_assert(0);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"On dead_list: %s stat: %u flags: %llu handler: %c",
				abt->client->name,
				(unsigned int)abt->client->status,
				(unsigned long long)abt->client->flags,
				abt->client->handler);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Please report this to the ophion developers!");
			continue;
		}
#endif

		s_assert(*((unsigned long *)abt->client) != 0xdeadbeef);
		op_dlinkDelete(ptr, &abort_list);

		/* Guard against double-exit when the client was already
		 * processed by another code path (e.g. ssl_process_dead_fd). */
		if (IsDead(abt->client))
		{
			op_free(abt);
			continue;
		}

		if (IsAnyServer(abt->client))
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Closing link to %s: %s",
				abt->client->name, abt->notice);

		/* Clear FLAGS_CLOSING so exit_client() will actually run. */
		abt->client->flags &= ~FLAGS_CLOSING;
		exit_client(abt->client, abt->client, &me, abt->notice);
		op_free(abt);
	}
}

void
dead_link(struct Client *client_p, int sendqex)
{
	s_assert(!IsMe(client_p));
	if (IsDead(client_p) || IsClosing(client_p) || IsMe(client_p))
		return;

	struct abort_client *abt = op_malloc(sizeof *abt);

	if (sendqex)
		op_strlcpy(abt->notice, "Max SendQ exceeded", sizeof abt->notice);
	else
		snprintf(abt->notice, sizeof abt->notice,
			"Write error: %s", strerror(errno));

	abt->client = client_p;
	SetIOError(client_p);
	SetDead(client_p);
	SetClosing(client_p);
	op_dlinkAdd(abt, &abt->node, &abort_list);
}

/* -------------------------------------------------------------------------
 * Generic client exit (removes from channels, cleans up user state)
 * ---------------------------------------------------------------------- */

static inline void
exit_generic_client(struct Client *client_p, struct Client *source_p,
		    struct Client *from, const char *comment)
{
	op_dlink_node *ptr, *next_ptr;

	if (IsOper(source_p))
		op_dlinkFindDestroy(source_p, &oper_list);

	if (source_p->user == NULL)
	{
		del_from_client_hash(source_p->name, source_p);
		remove_client_from_list(source_p);
		return;
	}

	/*
	 * Auditorium mode (+x) QUIT filtering: in +x channels, non-op/voiced
	 * members don't see QUITs from other non-op/voiced members.  We handle
	 * this with per-channel delivery guarded by a serial number.
	 */
	bool auditorium_quit_sent = false;

	if (chmode_flags['x'])
	{
		bool has_auditorium = false;
		op_dlink_node *aptr;

		OP_DLINK_FOREACH(aptr, source_p->user->channel.head)
		{
			struct membership *amsp  = aptr->data;
			struct Channel    *achptr = amsp->chptr;
			if ((achptr->mode.mode & chmode_flags['x']) &&
			    !is_chanop_voiced(amsp))
			{
				has_auditorium = true;
				break;
			}
		}

		if (has_auditorium)
		{
			op_dlink_node *cptr, *cnext, *uptr, *unext;
			++current_serial;

			OP_DLINK_FOREACH_SAFE(cptr, cnext, source_p->user->channel.head)
			{
				struct membership *mscptr = cptr->data;
				struct Channel    *chptr  = mscptr->chptr;
				bool auditorium_filtered  =
					(chptr->mode.mode & chmode_flags['x']) &&
					!is_chanop_voiced(mscptr);

				OP_DLINK_FOREACH_SAFE(uptr, unext, chptr->locmembers.head)
				{
					struct membership *msptr   = uptr->data;
					struct Client     *target_p = msptr->client_p;

					if (IsIOError(target_p) ||
					    target_p->serial == current_serial)
						continue;
					if (auditorium_filtered && !is_chanop_voiced(msptr))
						continue;

					target_p->serial = current_serial;
					sendto_one(target_p, ":%s!%s@%s QUIT :%s",
						source_p->name, source_p->username,
						source_p->host, comment);
				}
			}

			if (MyConnect(source_p) &&
			    source_p->serial != current_serial)
				sendto_one(source_p, ":%s!%s@%s QUIT :%s",
					source_p->name, source_p->username,
					source_p->host, comment);

			auditorium_quit_sent = true;
		}
	}

	if (!auditorium_quit_sent)
		sendto_common_channels_local(source_p, NOCAPS, NOCAPS,
			":%s!%s@%s QUIT :%s",
			source_p->name, source_p->username,
			source_p->host, comment);

	remove_user_from_channels(source_p);
	s_assert(source_p->user->channel.head == NULL);

	/* Clean up invites. */
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, source_p->user->invited.head)
		del_invite(ptr->data, source_p);

	del_all_accepts(source_p);

	whowas_add_history(source_p, 0);
	whowas_off_history(source_p);
	monitor_signoff(source_p);

	if (has_id(source_p))
		del_from_id_hash(source_p->id, source_p);
	del_from_hostname_hash(source_p->orighost, source_p);
	del_from_client_hash(source_p->name, source_p);
	remove_client_from_list(source_p);
}

/* -------------------------------------------------------------------------
 * Per-type exit handlers
 * ---------------------------------------------------------------------- */

static int
exit_remote_client(struct Client *client_p, struct Client *source_p,
		   struct Client *from, const char *comment)
{
	exit_generic_client(client_p, source_p, from, comment);

	if (source_p->servptr && source_p->servptr->serv)
		op_dlinkDelete(&source_p->lnode, &source_p->servptr->serv->users);

	if ((source_p->flags & FLAGS_KILLED) == 0)
		sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
			":%s QUIT :%s", use_id(source_p), comment);

	SetDead(source_p);
#ifdef DEBUG_EXITED_CLIENTS
	op_dlinkAddAlloc(source_p, &dead_remote_list);
#else
	op_dlinkAddAlloc(source_p, &dead_list);
#endif
	return CLIENT_EXITED;
}

static int
exit_unknown_client(struct Client *client_p, struct Client *source_p,
		    struct Client *from, const char *comment)
{
	authd_abort_client(source_p);
	op_dlinkDelete(&source_p->localClient->tnode, &unknown_list);

	if (!IsIOError(source_p))
		sendto_one(source_p, "ERROR :Closing Link: %s (%s)",
			source_p->user != NULL ? source_p->host : "127.0.0.1",
			comment);

	close_connection(source_p);

	if (has_id(source_p))
		del_from_id_hash(source_p->id, source_p);
	del_from_hostname_hash(source_p->host, source_p);
	if (!IsAnyServer(source_p))
		del_from_client_hash(source_p->name, source_p);
	remove_client_from_list(source_p);
	SetDead(source_p);
	op_dlinkAddAlloc(source_p, &dead_list);
	return CLIENT_EXITED;
}

static void
recurse_remove_clients(struct Client *source_p, const char *comment)
{
	struct Client *target_p;
	op_dlink_node *ptr, *ptr_next;

	if (IsMe(source_p) || source_p->serv == NULL)
		return;

	if (ConfigFileEntry.nick_delay > 0)
	{
		OP_DLINK_FOREACH_SAFE(ptr, ptr_next, source_p->serv->users.head)
		{
			target_p = ptr->data;
			target_p->flags |= FLAGS_KILLED;
			add_nd_entry(target_p->name);
			if (!IsDead(target_p) && !IsClosing(target_p))
				exit_remote_client(NULL, target_p, &me, comment);
		}
	}
	else
	{
		OP_DLINK_FOREACH_SAFE(ptr, ptr_next, source_p->serv->users.head)
		{
			target_p = ptr->data;
			target_p->flags |= FLAGS_KILLED;
			if (!IsDead(target_p) && !IsClosing(target_p))
				exit_remote_client(NULL, target_p, &me, comment);
		}
	}

	OP_DLINK_FOREACH_SAFE(ptr, ptr_next, source_p->serv->servers.head)
	{
		target_p = ptr->data;
		recurse_remove_clients(target_p, comment);
		qs_server(NULL, target_p, &me, comment);
	}
}

static void
remove_dependents(struct Client *client_p, struct Client *source_p,
		  struct Client *from, const char *comment,
		  const char *comment1)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, serv_list.head)
	{
		struct Client *to = ptr->data;
		if (IsMe(to) || to == source_p->from || to == client_p)
			continue;
		sendto_one(to, "SQUIT %s :%s", get_id(source_p, to), comment);
	}

	recurse_remove_clients(source_p, comment1);
}

static int
exit_remote_server(struct Client *client_p, struct Client *source_p,
		   struct Client *from, const char *comment)
{
	char comment1[HOSTLEN * 2 + 2];
	char newcomment[BUFSIZE];

	if (ConfigServerHide.flatten_links)
		op_strlcpy(comment1, "*.net *.split", sizeof comment1);
	else
		snprintf(comment1, sizeof comment1, "%s %s",
			source_p->servptr->name, source_p->name);

	if (IsPerson(from))
		snprintf(newcomment, sizeof newcomment, "by %s: %s",
			from->name, comment);

	remove_dependents(client_p, source_p, from,
		IsPerson(from) ? newcomment : comment, comment1);

	op_dlinkDelete(&source_p->lnode, &source_p->servptr->serv->servers);
	op_dlinkFindDestroy(source_p, &global_serv_list);

	struct Client *target_p = source_p->from;
	if (target_p != NULL && IsServer(target_p) &&
	    target_p != client_p && !IsMe(target_p) &&
	    (source_p->flags & FLAGS_KILLED) == 0)
		sendto_one(target_p, ":%s SQUIT %s :%s",
			get_id(from, target_p), get_id(source_p, target_p), comment);

	if (has_id(source_p))
		del_from_id_hash(source_p->id, source_p);
	del_from_client_hash(source_p->name, source_p);
	remove_client_from_list(source_p);
	scache_split(source_p->serv->nameinfo);

	SetDead(source_p);
#ifdef DEBUG_EXITED_CLIENTS
	op_dlinkAddAlloc(source_p, &dead_remote_list);
#else
	op_dlinkAddAlloc(source_p, &dead_list);
#endif
	return 0;
}

static int
qs_server(struct Client *client_p, struct Client *source_p,
	  struct Client *from, const char *comment)
{
	if (source_p->servptr && source_p->servptr->serv)
		op_dlinkDelete(&source_p->lnode, &source_p->servptr->serv->servers);
	else
		s_assert(0);

	op_dlinkFindDestroy(source_p, &global_serv_list);

	if (has_id(source_p))
		del_from_id_hash(source_p->id, source_p);
	del_from_client_hash(source_p->name, source_p);
	remove_client_from_list(source_p);
	scache_split(source_p->serv->nameinfo);

	SetDead(source_p);
	op_dlinkAddAlloc(source_p, &dead_list);
	return 0;
}

static int
exit_local_server(struct Client *client_p, struct Client *source_p,
		  struct Client *from, const char *comment)
{
	char comment1[HOSTLEN * 2 + 2];
	char newcomment[BUFSIZE];

	op_dlinkDelete(&source_p->localClient->tnode, &serv_list);
	op_dlinkFindDestroy(source_p, &global_serv_list);

	unsigned int sendk = source_p->localClient->sendK;
	unsigned int recvk = source_p->localClient->receiveK;

	snprintf(newcomment, sizeof newcomment, "by %s: %s",
		from == source_p ? me.name : from->name, comment);

	if (!IsIOError(source_p))
		sendto_one(source_p, "SQUIT %s :%s",
			use_id(source_p), newcomment);

	if (client_p != NULL && source_p != client_p && !IsIOError(source_p))
		sendto_one(source_p, "ERROR :Closing Link: 127.0.0.1 %s (%s)",
			source_p->name, comment);

	if (source_p->servptr && source_p->servptr->serv)
		op_dlinkDelete(&source_p->lnode, &source_p->servptr->serv->servers);
	else
		s_assert(0);

	close_connection(source_p);

	if (ConfigServerHide.flatten_links)
		op_strlcpy(comment1, "*.net *.split", sizeof comment1);
	else
		snprintf(comment1, sizeof comment1, "%s %s",
			source_p->servptr->name, source_p->name);

	if (source_p->serv != NULL)
		remove_dependents(client_p, source_p, from,
			IsPerson(from) ? newcomment : comment, comment1);

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
		"%s was connected for %ld seconds.  %d/%d sendK/recvK.",
		source_p->name,
		(long)op_current_time() - source_p->localClient->firsttime,
		sendk, recvk);
	ilog(L_SERVER, "%s was connected for %ld seconds.  %d/%d sendK/recvK.",
		source_p->name,
		(long)op_current_time() - source_p->localClient->firsttime,
		sendk, recvk);

	if (has_id(source_p))
		del_from_id_hash(source_p->id, source_p);
	del_from_client_hash(source_p->name, source_p);
	remove_client_from_list(source_p);
	scache_split(source_p->serv->nameinfo);

	SetDead(source_p);
	op_dlinkAddAlloc(source_p, &dead_list);
	return 0;
}

static int
exit_local_client(struct Client *client_p, struct Client *source_p,
		  struct Client *from, const char *comment)
{
	char tbuf[26];

	exit_generic_client(client_p, source_p, from, comment);
	clear_monitor(source_p);

	s_assert(IsPerson(source_p));
	op_dlinkDelete(&source_p->localClient->tnode, &lclient_list);
	op_dlinkDelete(&source_p->lnode, &me.serv->users);

	if (IsOper(source_p))
		op_dlinkFindDestroy(source_p, &local_oper_list);

	sendto_realops_snomask(SNO_CCONN, L_ALL,
		"Client exiting: %s (%s@%s) [%s] [%s]",
		source_p->name, source_p->username, source_p->host, comment,
		show_ip(NULL, source_p) ? source_p->sockhost : "255.255.255.255");

	sendto_realops_snomask(SNO_CCONNEXT, L_ALL,
		"CLIEXIT %s %s %s %s 0 %s",
		source_p->name, source_p->username, source_p->host,
		show_ip(NULL, source_p) ? source_p->sockhost : "255.255.255.255",
		comment);

	unsigned long on_for = op_current_time() - source_p->localClient->firsttime;
	ilog(L_USER, "%s (%3lu:%02lu:%02lu): %s!%s@%s %s %d/%d",
		op_ctime(op_current_time(), tbuf, sizeof tbuf),
		on_for / 3600, (on_for % 3600) / 60, on_for % 60,
		source_p->name, source_p->username, source_p->host,
		source_p->sockhost,
		source_p->localClient->sendK, source_p->localClient->receiveK);

	sendto_one(source_p, "ERROR :Closing Link: %s (%s)",
		source_p->host, comment);
	close_connection(source_p);

	if ((source_p->flags & FLAGS_KILLED) == 0)
		sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
			":%s QUIT :%s", use_id(source_p), comment);

	SetDead(source_p);
	op_dlinkAddAlloc(source_p, &dead_list);
	return CLIENT_EXITED;
}

/* -------------------------------------------------------------------------
 * exit_client — top-level exit dispatcher
 * ---------------------------------------------------------------------- */

int
exit_client(struct Client *client_p, struct Client *source_p,
	    struct Client *from, const char *comment)
{
	if (source_p == NULL)
		return -1;

	if (IsClosing(source_p))
		return -1;

	/* Set CLOSING first; write errors during cleanup must not re-add
	 * this client to the abort list. */
	SetClosing(source_p);

	hook_data_client_exit hdata = {
		.local_link = client_p,
		.target     = source_p,
		.from       = from,
		.comment    = comment,
	};
	call_hook(h_client_exit, &hdata);

	int ret = -1;

	if (MyConnect(source_p))
	{
		if (IsPerson(source_p))
			ret = exit_local_client(client_p, source_p, from, comment);
		else if (IsServer(source_p))
			ret = exit_local_server(client_p, source_p, from, comment);
		else if (!IsReject(source_p))
			ret = exit_unknown_client(client_p, source_p, from, comment);
	}
	else
	{
		if (IsPerson(source_p))
			ret = exit_remote_client(client_p, source_p, from, comment);
		else if (IsServer(source_p))
			ret = exit_remote_server(client_p, source_p, from, comment);
	}

	call_hook(h_after_client_exit, &hdata);
	return ret;
}

/* -------------------------------------------------------------------------
 * Connection close
 * ---------------------------------------------------------------------- */

void
close_connection(struct Client *client_p)
{
	s_assert(client_p != NULL);
	if (client_p == NULL)
		return;
	s_assert(MyConnect(client_p));
	if (!MyConnect(client_p))
		return;

	if (IsServer(client_p))
	{
		ServerStats.is_sv++;
		ServerStats.is_sbs += client_p->localClient->sendB;
		ServerStats.is_sbr += client_p->localClient->receiveB;
		ServerStats.is_sti += (unsigned long long)(op_current_time() -
				       client_p->localClient->firsttime);

		struct server_conf *server_p = find_server_conf(client_p->name);
		if (server_p != NULL)
		{
			server_p->hold = op_current_time();
			server_p->hold += (server_p->hold - client_p->localClient->lasttime >
					   HANGONGOODLINK) ?
					  HANGONRETRYDELAY : ConFreq(server_p->class);
		}
	}
	else if (IsClient(client_p))
	{
		ServerStats.is_cl++;
		ServerStats.is_cbs += client_p->localClient->sendB;
		ServerStats.is_cbr += client_p->localClient->receiveB;
		ServerStats.is_cti += (unsigned long long)(op_current_time() -
				       client_p->localClient->firsttime);
	}
	else
		ServerStats.is_ni++;

	client_release_connids(client_p);

	if (client_p->localClient->F != NULL)
	{
		if (!IsIOError(client_p))
		{
			/* Clear IsFlush so send_queued makes a best-effort attempt
			 * to deliver the queued ERROR message even if a previous
			 * write returned EAGAIN and left the flag set.  Without
			 * this, the client sees a clean EOF with no reason
			 * ("error 0 (connection closed by peer)"). */
			ClearFlush(client_p);
			send_queued(client_p);
		}
		op_close(client_p->localClient->F);
		client_p->localClient->F = NULL;
	}

	op_sendbuf_donebuf(&client_p->localClient->buf_sendq);
	op_linebuf_donebuf(&client_p->localClient->buf_recvq);
	detach_conf(client_p);
	detach_server_conf(client_p);

	client_p->from = NULL;
	ClearMyConnect(client_p);
	SetIOError(client_p);
}

void
error_exit_client(struct Client *client_p, int error)
{
	char errmsg[255];
	int current_error = op_get_sockerr(client_p->localClient->F);

	/*
	 * For a real socket error (error != 0) mark IOError immediately so
	 * close_connection() skips the send_queued() attempt on a broken
	 * socket (a write would fail and produce a spurious dead_link entry).
	 *
	 * For a clean EOF (error == 0) the remote has half-closed the TCP
	 * connection but can still receive data.  Deferring IOError until
	 * close_connection() allows the queued "ERROR :Closing Link" message
	 * to be delivered before the socket is shut down.  Without this the
	 * client receives a bare EOF with no reason string, which IRC client
	 * software reports as "reading data on socket: error 0 (connection
	 * closed by peer)".
	 */
	if (error != 0)
		SetIOError(client_p);

	if (IsServer(client_p) || IsHandshake(client_p))
	{
		bool netwide = is_remote_connect(client_p) && !IsServer(client_p);

		if (error == 0)
		{
			sendto_realops_snomask(SNO_GENERAL,
				netwide ? L_NETWIDE : L_ALL,
				"Server %s closed the connection", client_p->name);
			ilog(L_SERVER, "Server %s closed the connection",
				log_client_name(client_p, SHOW_IP));
		}
		else
		{
			sendto_realops_snomask(SNO_GENERAL,
				netwide ? L_NETWIDE : L_ALL,
				"Lost connection to %s: %s",
				client_p->name, strerror(current_error));
			ilog(L_SERVER, "Lost connection to %s: %s",
				log_client_name(client_p, SHOW_IP),
				strerror(current_error));
		}
	}

	if (error == 0)
		op_strlcpy(errmsg, "Remote host closed the connection", sizeof errmsg);
	else
		snprintf(errmsg, sizeof errmsg,
			"Read error: %s", strerror(current_error));

	exit_client(client_p, client_p, &me, errmsg);
}
