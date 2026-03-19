/*
 *  ircd-ratbox: A slightly useful ircd.
 *  s_user.c: User related functions.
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
 *  $Id: s_user.c 3586 2007-11-20 11:16:43Z nenolod $
 */

#include "stdinc.h"
#include "authproc.h"
#include "s_user.h"
#include "channel.h"
#include "class.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "listener.h"
#include "msg.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "logger.h"
#include "s_serv.h"
#include "s_stats.h"
#include "scache.h"
#include "send.h"
#include "supported.h"
#include "whowas.h"
#include "packet.h"
#include "reject.h"
#include "cache.h"
#include "hook.h"
#include "monitor.h"
#include "snomask.h"
#include "substitution.h"
#include "chmode.h"
#include "s_assert.h"
#include "auth_oper.h"
#include "geoip.h"

static void report_and_set_user_flags(struct Client *, const struct ConfItem *);
static void user_welcome(struct Client *source_p);

char umodebuf[128];

/*
 * orphaned_umodes — bitmask of umode flags whose module has been unloaded.
 * These modes are preserved so that users who had them set do not silently
 * lose them, but they cannot be newly set until a module re-claims them.
 */
static int orphaned_umodes = 0;

/*
 * user_modes[] — indexed lookup table: ASCII character → umode flag.
 *
 * Only the printable ASCII range [0x40, 0x7A] carries non-zero entries;
 * every other byte is zero.  The table is kept as a full 256-entry array
 * so that an unsigned char index never requires a bounds check.
 *
 * When adding a new built-in umode, place its flag at the corresponding
 * character offset.  Module-provided umodes are registered at run-time
 * via find_umode_slot() + construct_umodebuf().
 */
int user_modes[256] = {
	/* 0x00-0x3F: non-printable and punctuation — no umodes */
	[0x00 ... 0x3F] = 0,

	/* Upper-case letters [0x40 = '@' .. 0x5A = 'Z'] */
	['@'] = 0,
	['A'] = 0,
	['B'] = 0,
	['C'] = 0,
	['D'] = UMODE_DEAF,
	['E'] = 0,
	['F'] = 0,
	['G'] = 0,
	['H'] = UMODE_HIDEOPER,
	['I'] = 0,
	['J'] = 0,
	['K'] = 0,
	['L'] = 0,
	['M'] = 0,
	['N'] = 0,
	['O'] = 0,
	['P'] = 0,
	['Q'] = UMODE_NOFORWARD,
	['R'] = 0,
	['S'] = UMODE_SERVICE,
	['T'] = 0,
	['U'] = 0,
	['V'] = 0,
	['W'] = 0,
	['X'] = 0,
	['Y'] = 0,
	['Z'] = UMODE_SSLCLIENT,

	/* 0x5B-0x60: '[', '\', ']', '^', '_', '`' — no umodes */
	[0x5B ... 0x60] = 0,

	/* Lower-case letters [0x61 = 'a' .. 0x7A = 'z'] */
	['a'] = UMODE_ADMIN,
	['b'] = 0,
	['c'] = 0,
	['d'] = 0,
	['e'] = 0,
	['f'] = 0,
	['g'] = 0,
	['h'] = 0,
	['i'] = UMODE_INVISIBLE,
	['j'] = 0,
	['k'] = 0,
	['l'] = UMODE_LOCOPS,
	['m'] = 0,
	['n'] = 0,
	['o'] = UMODE_OPER,
	['p'] = 0,
	['q'] = 0,
	['r'] = 0,
	['s'] = UMODE_SERVNOTICE,
	['t'] = 0,
	['u'] = 0,
	['v'] = 0,
	['w'] = UMODE_WALLOP,
	['x'] = 0,
	['y'] = 0,
	['z'] = 0,

	/* 0x7B-0xFF: no umodes */
	[0x7B ... 0xFF] = 0,
};

/*
 * show_lusers — display user / server counts to a connecting client.
 */
void
show_lusers(struct Client *source_p)
{
	unsigned long lclients = op_dlink_list_length(&lclient_list);
	unsigned long lservs   = op_dlink_list_length(&serv_list);

	if (lclients > (unsigned long)MaxClientCount)
		MaxClientCount = lclients;
	if ((lclients + lservs) > (unsigned long)MaxConnectionCount)
		MaxConnectionCount = lclients + lservs;

	sendto_one_numeric(source_p, RPL_LUSERCLIENT, form_str(RPL_LUSERCLIENT),
	                   (Count.total - Count.invisi),
	                   Count.invisi,
	                   (int)op_dlink_list_length(&global_serv_list));

	if (op_dlink_list_length(&oper_list) > 0)
		sendto_one_numeric(source_p, RPL_LUSEROP,
		                   form_str(RPL_LUSEROP),
		                   (int)op_dlink_list_length(&oper_list));

	if (op_dlink_list_length(&unknown_list) > 0)
		sendto_one_numeric(source_p, RPL_LUSERUNKNOWN,
		                   form_str(RPL_LUSERUNKNOWN),
		                   (int)op_dlink_list_length(&unknown_list));

	if (op_dlink_list_length(&global_channel_list) > 0)
		sendto_one_numeric(source_p, RPL_LUSERCHANNELS,
		                   form_str(RPL_LUSERCHANNELS),
		                   op_dlink_list_length(&global_channel_list));

	sendto_one_numeric(source_p, RPL_LUSERME, form_str(RPL_LUSERME),
	                   (int)lclients, (int)lservs);

	sendto_one_numeric(source_p, RPL_LOCALUSERS,
	                   form_str(RPL_LOCALUSERS),
	                   (int)lclients, Count.max_loc,
	                   (int)lclients, Count.max_loc);

	sendto_one_numeric(source_p, RPL_GLOBALUSERS, form_str(RPL_GLOBALUSERS),
	                   Count.total, Count.max_tot,
	                   Count.total, Count.max_tot);

	sendto_one_numeric(source_p, RPL_STATSCONN,
	                   form_str(RPL_STATSCONN),
	                   MaxConnectionCount, MaxClientCount,
	                   Count.totalrestartcount);
}

/*
 * authd_check — evaluate an authd rejection decision.
 *
 * Returns true if the client was exited (rejected), false if accepted
 * or exempted.  Cold path: called at most once per connecting client.
 */
static bool __attribute__((cold))
authd_check(struct Client *client_p, struct Client *source_p)
{
	const struct ConfItem *aconf = source_p->localClient->att_conf;
	op_dlink_list varlist = { NULL, NULL, 0 };
	bool reject = false;
	char *reason;

	if (__builtin_expect(source_p->preClient->auth.accepted == true, 1))
		return false;

	substitution_append_var(&varlist, "nick",        source_p->name);
	substitution_append_var(&varlist, "ip",          source_p->sockhost);
	substitution_append_var(&varlist, "host",        source_p->host);
	substitution_append_var(&varlist, "dnsbl-host",
	    source_p->preClient->auth.data ? source_p->preClient->auth.data : "");
	substitution_append_var(&varlist, "network-name", ServerInfo.network_name);
	reason = substitution_parse(
	    source_p->preClient->auth.reason ? source_p->preClient->auth.reason : "",
	    &varlist);

	switch (source_p->preClient->auth.cause)
	{
	case 'B':   /* DNSBL */
		{
			char *dnsbl_name = source_p->preClient->auth.data;

			if (dnsbl_stats != NULL)
			{
				struct DNSBLEntryStats *stats =
				    op_dictionary_retrieve(dnsbl_stats, dnsbl_name);
				if (stats != NULL)
					stats->hits++;
			}

			if (IsExemptKline(source_p) || IsConfExemptDNSBL(aconf))
			{
				sendto_one_notice(source_p,
				    ":*** Your IP address %s is listed in %s, but you are exempt",
				    source_p->sockhost, dnsbl_name);
				break;
			}

			if(!(source_p->preClient->auth.flags & AUTHC_F_NOLOG))
				sendto_realops_snomask(SNO_REJ, L_NETWIDE,
				    "Listed on DNSBL %s: %s (%s@%s) [%s] [%s]",
				    dnsbl_name, source_p->name, source_p->username,
				    source_p->host,
				    IsIPSpoof(source_p) ? "255.255.255.255" : source_p->sockhost,
				    source_p->info);

			sendto_one(source_p, form_str(ERR_YOUREBANNEDCREEP),
			    me.name, source_p->name, reason);
			sendto_one_notice(source_p,
			    ":*** Your IP address %s is listed in %s",
			    source_p->sockhost, dnsbl_name);
			add_reject(source_p, NULL, NULL, NULL, "Banned (listed in a DNSBL)");
			exit_client(client_p, source_p, &me, "Banned (listed in a DNSBL)");
			reject = true;
		}
		break;

	case 'O':   /* Open proxy */
		{
			char *proxy = source_p->preClient->auth.data;

			if (proxy == NULL)
			{
				ierror("authd sent us a null OPM data string");
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
				    "authd sent us a null OPM data string");
				break;
			}

			char *port = strrchr(proxy, ':');
			if (port == NULL)
			{
				ierror("authd sent us a malformed OPM string %s", proxy);
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
				    "authd sent us a malformed OPM string %s", proxy);
				break;
			}
			*(port++) = '\0';   /* terminate proxy type, advance to port */

			if (IsExemptKline(source_p) || IsConfExemptProxy(aconf))
			{
				sendto_one_notice(source_p,
				    ":*** Your IP address %s has been detected as an open proxy "
				    "(type %s, port %s), but you are exempt",
				    source_p->sockhost, proxy, port);
				break;
			}

			sendto_realops_snomask(SNO_REJ, L_NETWIDE,
			    "Open proxy %s/%s: %s (%s@%s) [%s] [%s]",
			    proxy, port,
			    source_p->name, source_p->username, source_p->host,
			    IsIPSpoof(source_p) ? "255.255.255.255" : source_p->sockhost,
			    source_p->info);

			sendto_one(source_p, form_str(ERR_YOUREBANNEDCREEP),
			    me.name, source_p->name, reason);
			sendto_one_notice(source_p,
			    ":*** Your IP address %s has been detected as an open proxy "
			    "(type %s, port %s)",
			    source_p->sockhost, proxy, port);
			add_reject(source_p, NULL, NULL, NULL, "Banned (Open proxy)");
			exit_client(client_p, source_p, &me, "Banned (Open proxy)");
			reject = true;
		}
		break;

	default:    /* Unknown rejection cause */
		if (IsExemptKline(source_p))
		{
			sendto_one_notice(source_p,
			    ":*** You were rejected, but you are exempt (reason: %s)",
			    reason);
			break;
		}

		sendto_realops_snomask(SNO_REJ, L_NETWIDE,
		    "Rejected by authentication system (reason %s): %s (%s@%s) [%s] [%s]",
		    reason, source_p->name, source_p->username, source_p->host,
		    IsIPSpoof(source_p) ? "255.255.255.255" : source_p->sockhost,
		    source_p->info);

		sendto_one(source_p, form_str(ERR_YOUREBANNEDCREEP),
		    me.name, source_p->name, reason);
		sendto_one_notice(source_p,
		    ":*** Rejected by authentication system: %s", reason);
		add_reject(source_p, NULL, NULL, NULL, "Banned (authentication system)");
		exit_client(client_p, source_p, &me, "Banned (authentication system)");
		reject = true;
		break;
	}

	if (reject)
		ServerStats.is_ref++;

	substitution_free(&varlist);
	return reject;
}

/*
 * register_local_user — complete the registration of a fully-handshook client.
 *
 * Called once both NICK and USER (and optionally CAP / SASL) have been
 * received.  Returns 0 on success, CLIENT_EXITED if the client was dropped.
 */
int
register_local_user(struct Client *client_p, struct Client *source_p)
{
	s_assert(source_p != NULL);
	s_assert(MyConnect(source_p));

	if (__builtin_expect(source_p == NULL, 0))
		return -1;
	if (IsAnyDead(source_p))
		return -1;

	/* Ping-cookie handshake. */
	if (ConfigFileEntry.ping_cookie)
	{
		if (!(source_p->flags & FLAGS_PINGSENT) &&
		    source_p->localClient->random_ping == 0)
		{
			uint32_t nonce;
			op_get_random(&nonce, sizeof(nonce));
			source_p->localClient->random_ping = nonce | 1u;
			sendto_one(source_p, "PING :%08X",
			           (unsigned int)source_p->localClient->random_ping);
			source_p->flags |= FLAGS_PINGSENT;
			return -1;
		}
		if (!(source_p->flags & FLAGS_PING_COOKIE))
			return -1;
	}

	/* Waiting for CAP negotiation or authd. */
	if (source_p->flags & FLAGS_CLICAP)
		return -1;
	if (source_p->preClient->auth.cid)
		return -1;

	/* Mark registration timestamp. */
	source_p->localClient->firsttime =
	    client_p->localClient->last = op_current_time();

	/*
	 * Strip any '[' brackets from the username.  Identd is not used, so
	 * IsGotId is never set for local clients; a '[' can only appear if the
	 * client sent it in their USER command.  Strip it to keep usernames
	 * clean regardless of the source.
	 */
	char myusername[USERLEN + 1];
	if (!IsGotId(source_p) && strchr(source_p->username, '[') != NULL)
	{
		const char *p = source_p->username;
		int i = 0;
		while (*p && i < USERLEN)
		{
			if (*p != '[')
				myusername[i++] = *p;
			p++;
		}
		myusername[i] = '\0';
	}
	else
	{
		op_strlcpy(myusername, source_p->username, sizeof myusername);
	}

	int status;
	if ((status = check_client(client_p, source_p, myusername)) < 0)
		return CLIENT_EXITED;

	/* Apply any nick override from auth/conf. */
	if (*source_p->preClient->spoofnick)
	{
		char note[NAMELEN + 10];
		del_from_client_hash(source_p->name, source_p);
		op_strlcpy(source_p->name, source_p->preClient->spoofnick, NICKLEN + 1);
		add_to_client_hash(source_p->name, source_p);
		snprintf(note, sizeof note, "Nick: %s", source_p->name);
		op_note(source_p->localClient->F, note);
	}

	if (!valid_hostname(source_p->host))
	{
		sendto_one_notice(source_p,
		    ":*** Notice -- You have an illegal character in your hostname");
		op_strlcpy(source_p->host, source_p->sockhost, sizeof source_p->host);
	}

	struct ConfItem *aconf = source_p->localClient->att_conf;
	if (__builtin_expect(aconf == NULL, 0))
	{
		exit_client(client_p, source_p, &me, "*** Not Authorised");
		return CLIENT_EXITED;
	}

	if (IsConfSSLNeeded(aconf) && !IsSSL(source_p))
	{
		ServerStats.is_ref++;
		sendto_one_notice(source_p,
		    ":*** Notice -- You need to use SSL/TLS to use this server");
		exit_client(client_p, source_p, &me, "Use SSL/TLS");
		return CLIENT_EXITED;
	}

	if (IsSCTP(source_p) && !IsConfAllowSCTP(aconf))
	{
		ServerStats.is_ref++;
		sendto_one_notice(source_p,
		    ":*** Notice -- You are not allowed to use SCTP on this server");
		exit_client(client_p, source_p, &me, "SCTP not allowed");
		return CLIENT_EXITED;
	}

	if (!IsGotId(source_p))
	{
		if (!IsConfDoSpoofIp(aconf) || !strchr(aconf->info.name, '@'))
			op_strlcpy(source_p->username, myusername, sizeof source_p->username);
	}

	if (IsNeedSasl(aconf) && !*source_p->user->suser)
	{
		ServerStats.is_ref++;
		sendto_one_notice(source_p,
		    ":*** Notice -- You need to identify via SASL to use this server");
		exit_client(client_p, source_p, &me, "SASL access only");
		return CLIENT_EXITED;
	}

	/* Password check. */
	if (!EmptyString(aconf->passwd))
	{
		const char *encr;
		if (EmptyString(source_p->localClient->passwd))
			encr = "";
		else if (IsConfEncrypted(aconf))
			encr = op_crypt(source_p->localClient->passwd, aconf->passwd);
		else
			encr = source_p->localClient->passwd;

		if (encr == NULL || strcmp(encr, aconf->passwd))
		{
			ServerStats.is_ref++;
			sendto_one(source_p, form_str(ERR_PASSWDMISMATCH),
			           me.name, source_p->name);
			exit_client(client_p, source_p, &me, "Bad Password");
			return CLIENT_EXITED;
		}

		if (source_p->localClient->passwd)
		{
			memset(source_p->localClient->passwd, 0,
			       strlen(source_p->localClient->passwd));
			op_free(source_p->localClient->passwd);
			source_p->localClient->passwd = NULL;
		}
	}

	report_and_set_user_flags(source_p, aconf);

	/* Hard client limit (bypass for F-lined clients). */
	if (op_dlink_list_length(&lclient_list) >=
	    (unsigned long)GlobalSetOptions.maxclients &&
	    !IsConfExemptLimits(aconf))
	{
		sendto_realops_snomask(SNO_FULL, L_ALL,
		    "Too many clients, rejecting %s[%s].",
		    source_p->name, source_p->host);
		ServerStats.is_ref++;
		exit_client(client_p, source_p, &me, "Sorry, server is full - try later");
		return CLIENT_EXITED;
	}

	/* X-line check (kline exemption covers xline too). */
	if (!IsExemptKline(source_p))
	{
		struct ConfItem *xconf = find_xline(source_p->info, 1);
		if (xconf != NULL)
		{
			ServerStats.is_ref++;
			add_reject(source_p, xconf->host, NULL, NULL, NULL);
			exit_client(client_p, source_p, &me, "Bad user info");
			return CLIENT_EXITED;
		}
	}

	if (authd_check(client_p, source_p))
		return CLIENT_EXITED;

	if (!valid_username(source_p->username))
	{
		sendto_realops_snomask(SNO_REJ, L_ALL,
		    "Invalid username: %s (%s@%s)",
		    source_p->name, source_p->username, source_p->host);
		ServerStats.is_ref++;
		sendto_one_notice(source_p,
		    ":*** Your username is invalid. Please make sure that your username "
		    "contains only alphanumeric characters.");
		char tmpstr2[BUFSIZE];
		snprintf(tmpstr2, sizeof tmpstr2,
		         "Invalid username [%s]", source_p->username);
		exit_client(client_p, source_p, &me, tmpstr2);
		return CLIENT_EXITED;
	}

	/* Snapshot original hostname before any spoofing. */
	op_strlcpy(source_p->orighost, source_p->host, HOSTLEN + 1);

	if (*source_p->preClient->spoofuser)
		op_strlcpy(source_p->username, source_p->preClient->spoofuser, USERLEN + 1);
	if (*source_p->preClient->spoofhost)
	{
		op_strlcpy(source_p->host, source_p->preClient->spoofhost, HOSTLEN + 1);
		if (irccmp(source_p->host, source_p->orighost))
			SetDynSpoof(source_p);
	}

	source_p->umodes |=
	    ConfigFileEntry.default_umodes &
	    ~ConfigFileEntry.oper_only_umodes &
	    ~orphaned_umodes;

	call_hook(h_new_local_user, source_p);

	if (IsAnyDead(source_p))
		return CLIENT_EXITED;

	/* Past this point we must not abort registration. */

	char ipaddr[HOSTIPLEN];
	op_inet_ntop_sock((struct sockaddr *)&source_p->localClient->ip,
	                  ipaddr, sizeof ipaddr);

	/* Perform GeoIP lookup before the connection notice so the geo
	 * data is available to include in the oper snotice below. */
	geoip_lookup_client(source_p);

	sendto_realops_snomask(SNO_CCONN, L_ALL,
	    "Client connecting: %s (%s@%s) [%s] {%s} <%s> [%s]",
	    source_p->name, source_p->username, source_p->orighost,
	    show_ip(NULL, source_p) ? ipaddr : "255.255.255.255",
	    get_client_class(source_p),
	    *source_p->user->suser ? source_p->user->suser : "*",
	    source_p->info);

	/* Emit a supplementary GeoIP notice to opers watching connections. */
	if (source_p->localClient->geoip_country[0] != '\0')
	{
		char geo_loc[192];
		char asn_buf[96] = "";
		geoip_format_location(source_p, geo_loc, sizeof geo_loc);
		if (source_p->localClient->geoip_asn != 0)
		{
			if (source_p->localClient->geoip_asorg[0])
				snprintf(asn_buf, sizeof asn_buf, " \xe2\x80\x94 %s (AS%u)",
				         source_p->localClient->geoip_asorg,
				         source_p->localClient->geoip_asn);
			else
				snprintf(asn_buf, sizeof asn_buf, " \xe2\x80\x94 AS%u",
				         source_p->localClient->geoip_asn);
		}
		sendto_realops_snomask(SNO_CCONN, L_ALL,
		    "GeoIP: %s (%s@%s) connecting from %s%s",
		    source_p->name, source_p->username, source_p->orighost,
		    geo_loc, asn_buf);
	}

	sendto_realops_snomask(SNO_CCONNEXT, L_ALL,
	    "CLICONN %s %s %s %s %s %s 0 %s %s",
	    source_p->name, source_p->username, source_p->orighost,
	    show_ip(NULL, source_p) ? ipaddr : "255.255.255.255",
	    get_client_class(source_p),
	    show_ip(NULL, source_p) ? source_p->localClient->fullcaps : "<hidden> <hidden>",
	    *source_p->user->suser ? source_p->user->suser : "*",
	    source_p->info);

	add_to_hostname_hash(source_p->orighost, source_p);

	if (!*source_p->id)
	{
		op_strlcpy(source_p->id, generate_uid(), sizeof source_p->id);
		add_to_id_hash(source_p->id, source_p);
	}

	if (IsSSL(source_p) && !IsInsecure(source_p))
		source_p->umodes |= UMODE_SSLCLIENT;

	if (source_p->umodes & UMODE_INVISIBLE)
		Count.invisi++;

	s_assert(!IsClient(source_p));
	op_dlinkMoveNode(&source_p->localClient->tnode, &unknown_list, &lclient_list);
	SetClient(source_p);

	source_p->servptr = &me;
	op_dlinkAdd(source_p, &source_p->lnode, &source_p->servptr->serv->users);

	if (++Count.total > Count.max_tot)
		Count.max_tot = Count.total;
	Count.totalrestartcount++;

	s_assert(source_p->localClient != NULL);

	if (op_dlink_list_length(&lclient_list) > (unsigned long)Count.max_loc)
	{
		Count.max_loc = op_dlink_list_length(&lclient_list);
		if (!(Count.max_loc % 10))
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "New Max Local Clients: %d", Count.max_loc);
	}

	source_p->localClient->targets_free =
	    find_tgchange(source_p->sockhost) ? TGCHANGE_INITIAL_LOW : TGCHANGE_INITIAL;

	monitor_signon(source_p);
	user_welcome(source_p);

	/* Grant pre-authenticated oper status from SASL. */
	if (source_p->localClient->pending_oper != NULL)
	{
		struct oper_conf *oper_p  = source_p->localClient->pending_oper;
		const char       *method  = source_p->localClient->pending_oper_method
		                            ? source_p->localClient->pending_oper_method
		                            : "SASL";
		source_p->localClient->pending_oper        = NULL;
		source_p->localClient->pending_oper_method = NULL;
		oper_up(source_p, oper_p);
		oper_log_success(source_p, oper_p, method);
	}

	free_pre_client(source_p);
	introduce_client(client_p, source_p, source_p->user, source_p->name, 1);

	/*
	 * If the client pre-authenticated as an oper via SASL, propagate the
	 * oper state now that introduce_client() has sent EUID to all servers.
	 * Remote servers need the OPER message to learn the privset name; the
	 * oper umodes are already encoded in the EUID mode string.
	 */
	if (IsOper(source_p) && source_p->user->opername != NULL)
	{
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
		              ":%s OPER %s %s",
		              use_id(source_p), source_p->user->opername,
		              source_p->user->privset->name);
	}

	return 0;
}

/*
 * introduce_client — announce a newly registered client to the network.
 *
 * Sends EUID (if both sides support it) or UID to all linked servers,
 * followed by CERTFP / REALHOST / LOGIN ENCAP bursts as required.
 */
void
introduce_client(struct Client *client_p, struct Client *source_p,
                 struct User *user, const char *nick, int use_euid)
{
	char ubuf[BUFSIZE];
	hook_data_umode_changed hdata;
	hook_data_client hdata2;

	/*
	 * Build the complete umode string (old=0 → all current modes) for the
	 * UID/EUID server burst.  For non-oper local clients this is also the
	 * initial MODE notification they receive.
	 *
	 * SASL opers already received their complete initial MODE from oper_up()
	 * (which used local_old=0 for the registration path).  Passing NULL here
	 * for those clients builds ubuf without sending a duplicate MODE line.
	 */
	if (MyClient(source_p) && !IsOper(source_p))
		send_umode(source_p, source_p, 0, ubuf);
	else
		send_umode(NULL, source_p, 0, ubuf);

	if (!*ubuf)
	{
		ubuf[0] = '+';
		ubuf[1] = '\0';
	}

	s_assert(has_id(source_p));

	if (use_euid)
		sendto_server(client_p, NULL, CAP_EUID | CAP_TS6, NOCAPS,
		              ":%s EUID %s %d %ld %s %s %s %s %s %s %s :%s",
		              source_p->servptr->id, nick,
		              source_p->hopcount + 1,
		              (long)source_p->tsinfo, ubuf,
		              source_p->username, source_p->host,
		              IsIPSpoof(source_p) ? "0" : source_p->sockhost,
		              source_p->id,
		              IsDynSpoof(source_p) ? source_p->orighost : "*",
		              EmptyString(source_p->user->suser) ? "*" : source_p->user->suser,
		              source_p->info);

	sendto_server(client_p, NULL, CAP_TS6, use_euid ? CAP_EUID : NOCAPS,
	              ":%s UID %s %d %ld %s %s %s %s %s :%s",
	              source_p->servptr->id, nick,
	              source_p->hopcount + 1,
	              (long)source_p->tsinfo, ubuf,
	              source_p->username, source_p->host,
	              IsIPSpoof(source_p) ? "0" : source_p->sockhost,
	              source_p->id, source_p->info);

	if (!EmptyString(source_p->certfp))
		sendto_server(client_p, NULL, CAP_TS6, NOCAPS,
		              ":%s ENCAP * CERTFP :%s",
		              use_id(source_p), source_p->certfp);

	if (IsDynSpoof(source_p))
		sendto_server(client_p, NULL, CAP_TS6, use_euid ? CAP_EUID : NOCAPS,
		              ":%s ENCAP * REALHOST %s",
		              use_id(source_p), source_p->orighost);

	if (!EmptyString(source_p->user->suser))
		sendto_server(client_p, NULL, CAP_TS6, use_euid ? CAP_EUID : NOCAPS,
		              ":%s ENCAP * LOGIN %s",
		              use_id(source_p), source_p->user->suser);

	if (MyConnect(source_p) && source_p->localClient->passwd)
	{
		if (!EmptyString(ConfigFileEntry.identifyservice) &&
		    !EmptyString(ConfigFileEntry.identifycommand))
		{
			/* Locate the identify service client (user@server form). */
			char *p = strchr(ConfigFileEntry.identifyservice, '@');
			struct Client *identifyservice_p =
			    (p != NULL) ? find_named_client(p + 1) : NULL;

			if (identifyservice_p != NULL)
			{
				if (!EmptyString(source_p->localClient->auth_user))
					sendto_one(identifyservice_p,
					           ":%s PRIVMSG %s :%s %s %s",
					           get_id(source_p, identifyservice_p),
					           ConfigFileEntry.identifyservice,
					           ConfigFileEntry.identifycommand,
					           source_p->localClient->auth_user,
					           source_p->localClient->passwd);
				else
					sendto_one(identifyservice_p,
					           ":%s PRIVMSG %s :%s %s",
					           get_id(source_p, identifyservice_p),
					           ConfigFileEntry.identifyservice,
					           ConfigFileEntry.identifycommand,
					           source_p->localClient->passwd);
			}
		}
		memset(source_p->localClient->passwd, 0,
		       strlen(source_p->localClient->passwd));
		op_free(source_p->localClient->passwd);
		source_p->localClient->passwd = NULL;
	}

	hdata.client = source_p;
	/*
	 * For remote clients introduced via UID/EUID burst, fire umode_changed
	 * with oldumodes=0 so hooks such as h_event_oper can detect the
	 * initial mode state as a first-time transition (needed for remote
	 * oper discovery by the Python event bridge).
	 *
	 * For local clients that already went through oper_up() (SASL
	 * pre-authentication), we must NOT use old=0: oper_up() already fired
	 * umode_changed with the correct before/after snapshot.  Firing again
	 * with old=0 re-triggers every "mode just set" hook — h_oper_vhost_umode_changed
	 * would apply the vhost a second time, h_event_oper would dispatch a
	 * duplicate OPER event, etc.  Pass the current umodes as oldumodes so
	 * all transition-detection guards (oldumodes & UMODE_OPER) correctly
	 * see "no change here".
	 */
	if (MyConnect(source_p) && IsOper(source_p))
	{
		hdata.oldumodes  = source_p->umodes;
		hdata.oldsnomask = source_p->snomask;
	}
	else
	{
		hdata.oldumodes  = 0;
		hdata.oldsnomask = 0;
	}
	call_hook(h_umode_changed, &hdata);

	hdata2.client = client_p;
	hdata2.target = source_p;
	call_hook(h_introduce_client, &hdata2);
}

/*
 * valid_hostname — validate a hostname string.
 *
 * Returns true if the string is a syntactically valid IRC hostname.
 * Does not allow a leading dot/colon/slash, requires at least one
 * separator (dot/colon/slash) and rejects a CIDR-style slash followed
 * by a digit.
 */
bool
valid_hostname(const char *hostname)
{
	s_assert(hostname != NULL);

	if (hostname == NULL)
		return false;
	if (!strcmp(hostname, "localhost"))
		return true;

	const char *p = hostname;

	if (*p == '.' || *p == ':' || *p == '/')
		return false;

	const char *last_slash = NULL;
	int found_sep = 0;

	while (*p)
	{
		if (!IsHostChar(*p))
			return false;
		if (*p == '.' || *p == ':')
			found_sep++;
		else if (*p == '/')
		{
			found_sep++;
			last_slash = p;
		}
		p++;
	}

	if (found_sep == 0)
		return false;
	if (last_slash && IsDigit(last_slash[1]))
		return false;

	return true;
}

/*
 * valid_username — validate a username / ident string.
 *
 * Permits an optional leading '~', requires the first real character to be
 * alphanumeric, and allows dots (up to ConfigFileEntry.dots_in_ident) as
 * internal separators.
 */
bool
valid_username(const char *username)
{
	s_assert(username != NULL);

	if (username == NULL)
		return false;

	const char *p = username;
	if (*p == '~')
		p++;

	if (!IsAlNum(*p))
		return false;

	int dots = 0;
	while (*++p)
	{
		if (*p == '.' && ConfigFileEntry.dots_in_ident)
		{
			if (++dots > ConfigFileEntry.dots_in_ident)
				return false;
			if (!IsUserChar(p[1]))
				return false;
		}
		else if (!IsUserChar(*p))
		{
			return false;
		}
	}
	return true;
}

/*
 * report_and_set_user_flags — apply auth-line exemptions to a new client.
 *
 * Sets the appropriate flag bits on source_p and sends a notice for each
 * exemption granted.  Cold path: called once per connecting user.
 */
static void __attribute__((cold))
report_and_set_user_flags(struct Client *source_p, const struct ConfItem *aconf)
{
	if (IsConfDoSpoofIp(aconf))
		sendto_one_notice(source_p, ":*** Spoofing your IP");

	if (IsConfExemptKline(aconf))
	{
		SetExemptKline(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from K/X lines");
	}

	/* DNSBL exemption — only notify separately when not already kline-exempt. */
	if (IsConfExemptDNSBL(aconf) && !IsConfExemptKline(aconf))
		sendto_one_notice(source_p, ":*** You are exempt from DNSBL listings");

	if (IsConfExemptLimits(aconf))
		sendto_one_notice(source_p, ":*** You are exempt from user limits");

	if (IsConfExemptFlood(aconf))
	{
		SetExemptFlood(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from flood limits");
	}

	if (IsConfExemptSpambot(aconf))
	{
		SetExemptSpambot(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from spambot checks");
	}

	if (IsConfExemptJupe(aconf))
	{
		SetExemptJupe(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from juped channel warnings");
	}

	if (IsConfExemptResv(aconf))
	{
		SetExemptResv(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from resvs");
	}

	if (IsConfExemptShide(aconf))
	{
		SetExemptShide(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from serverhiding");
	}

	if (IsConfExtendChans(aconf))
	{
		SetExtendChans(source_p);
		sendto_one_notice(source_p, ":*** You are exempt from normal channel limits");
	}
}

/*
 * build_umode_str — write the current mode string "+xyz" for a umodes bitmask
 * into buf.  buf must be at least 130 bytes ('+' + 128 possible flags + NUL).
 */
static void
build_umode_str(int umodes, char *buf)
{
	char *m = buf;
	*m++ = '+';
	for (int i = 0; i < 128; i++)
		if (umodes & user_modes[i])
			*m++ = (char)i;
	*m = '\0';
}

/*
 * show_other_user_mode — send the mode string of another user to an oper.
 *
 * Only reachable when the requesting client holds "auspex" privilege.
 */
static void __attribute__((cold))
show_other_user_mode(struct Client *source_p, const struct Client *target_p)
{
	char buf[BUFSIZE];
	build_umode_str(target_p->umodes, buf);

	if (MyConnect(target_p) && target_p->snomask != 0)
		sendto_one_notice(source_p, ":Modes for %s are %s %s",
		                  target_p->name, buf,
		                  construct_snobuf(target_p->snomask));
	else
		sendto_one_notice(source_p, ":Modes for %s are %s",
		                  target_p->name, buf);
}

/*
 * user_mode — process a MODE change request from a client or server.
 *
 * Hot path: every mode change from every local user flows through here.
 * Field accesses on source_p are hoisted into locals to avoid repeated
 * pointer dereferences across the mode-character loop.
 */
int __attribute__((hot))
user_mode(struct Client *client_p, struct Client *source_p,
          int parc, const char *parv[])
{
	if (__builtin_expect(parc < 2, 0))
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
		           me.name, source_p->name, "MODE");
		return 0;
	}

	struct Client *target_p =
	    MyClient(source_p) ? find_named_person(parv[1]) : find_person(parv[1]);

	if (__builtin_expect(target_p == NULL, 0))
	{
		if (MyConnect(source_p))
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
			                   form_str(ERR_NOSUCHCHANNEL), parv[1]);
		return 0;
	}

	if (__builtin_expect(IsServer(source_p), 0))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ADMIN,
		    "*** Mode for User %s from %s", parv[1], source_p->name);
		return 0;
	}

	if (source_p != target_p)
	{
		if (HasPrivilege(source_p, "auspex") && parc < 3)
			show_other_user_mode(source_p, target_p);
		else
			sendto_one(source_p, form_str(ERR_USERSDONTMATCH),
			           me.name, source_p->name);
		return 0;
	}

	/* Query with no mode string — send current modes. */
	if (parc < 3)
	{
		char buf[BUFSIZE];
		build_umode_str(source_p->umodes, buf);

		sendto_one_numeric(source_p, RPL_UMODEIS, form_str(RPL_UMODEIS), buf);

		if (source_p->snomask != 0)
			sendto_one_numeric(source_p, RPL_SNOMASK, form_str(RPL_SNOMASK),
			                   construct_snobuf(source_p->snomask));
		return 0;
	}

	/* Snapshot current state for delta computation. */
	int setflags         = source_p->umodes;
	unsigned int setsnomask = source_p->snomask;

	/* Hoist frequently-accessed flags out of the loop. */
	const bool my_connect = MyConnect(source_p);
	const bool is_oper    = IsOper(source_p);
	const unsigned int oper_only = ConfigFileEntry.oper_only_umodes;

	int what      = MODE_ADD;
	bool badflag  = false;
	bool showsnomask = false;

	for (const char *pm = parv[2]; *pm; pm++)
	{
		switch (*pm)
		{
		case '+':
			what = MODE_ADD;
			continue;
		case '-':
			what = MODE_DEL;
			continue;

		case 'o':
			if (what == MODE_ADD)
			{
				if (IsServer(client_p) && !IsOper(source_p))
				{
					Count.oper++;
					SetOper(source_p);
					op_dlinkAddAlloc(source_p, &oper_list);
				}
			}
			else
			{
				if (!IsOper(source_p))
					break;

				ClearOper(source_p);
				source_p->umodes &= ~UMODE_HIDEOPER;
				Count.oper--;

				if (my_connect)
				{
					source_p->umodes &= ~oper_only;
					op_dlinkFindDestroy(source_p, &local_oper_list);
				}

				op_free(source_p->user->opername);
				source_p->user->opername = NULL;

				if (source_p->user->privset != NULL)
				{
					privilegeset_unref(source_p->user->privset);
					source_p->user->privset = NULL;
				}

				op_dlinkFindDestroy(source_p, &oper_list);
			}
			break;

		/* Burst-only / whitespace — silently skip. */
		case 'S':
		case 'Z':
		case ' ':
		case '\n':
		case '\r':
		case '\t':
			break;

		case 's':
			if (my_connect)
			{
				if ((oper_only & UMODE_SERVNOTICE) &&
				    (!is_oper || !HasPrivilege(source_p, "mode:servnotice")))
				{
					if (what == MODE_ADD || source_p->umodes & UMODE_SERVNOTICE)
						badflag = true;
					continue;
				}
				showsnomask = true;
				if (what == MODE_ADD)
				{
					if (parc > 3)
						source_p->snomask =
						    parse_snobuf_to_mask(source_p->snomask, parv[3]);
					else
						source_p->snomask |= SNO_GENERAL;
				}
				else
				{
					source_p->snomask = 0;
				}
				source_p->umodes = source_p->snomask
				    ? (source_p->umodes | UMODE_SERVNOTICE)
				    : (source_p->umodes & ~UMODE_SERVNOTICE);
				break;
			}
			/* Remote 's' falls through to default lookup. */
			/* FALLTHROUGH */
		case 'H':
			/* +H (hide oper/admin status) is oper-only for local clients.
			 * Remote servers may freely propagate the mode for their opers. */
			if (my_connect && !is_oper)
			{
				if (what == MODE_ADD || (source_p->umodes & UMODE_HIDEOPER))
					badflag = true;
				break;
			}
			if (what == MODE_ADD)
				source_p->umodes |= UMODE_HIDEOPER;
			else
				source_p->umodes &= ~UMODE_HIDEOPER;
			break;

		default:
			/* +Q is only valid when channel forwarding is enabled. */
			if (my_connect && *pm == 'Q' && !ConfigChannel.use_forward)
			{
				badflag = true;
				break;
			}

			{
				int flag = user_modes[(unsigned char)*pm];
				if (__builtin_expect(flag != 0, 1))
				{
					if (my_connect &&
					    ((!is_oper && (oper_only & flag)) ||
					     (orphaned_umodes & flag)))
					{
						if (what == MODE_ADD || (source_p->umodes & flag))
							badflag = true;
					}
					else
					{
						if (what == MODE_ADD)
							source_p->umodes |= flag;
						else
							source_p->umodes &= ~flag;
					}
				}
				else if (my_connect)
				{
					badflag = true;
				}
			}
			break;
		}
	}

	if (__builtin_expect(badflag, 0))
		sendto_one(source_p, form_str(ERR_UMODEUNKNOWNFLAG),
		           me.name, source_p->name);

	if (MyClient(source_p))
	{
		if ((oper_only & UMODE_SERVNOTICE) &&
		    !HasPrivilege(source_p, "mode:servnotice"))
			source_p->umodes &= ~UMODE_SERVNOTICE;

		if (!(source_p->umodes & UMODE_SERVNOTICE) && source_p->snomask != 0)
		{
			source_p->snomask = 0;
			showsnomask = true;
		}
	}

	if (MyClient(source_p) && (source_p->snomask & SNO_NCHANGE) && !IsOperN(source_p))
	{
		sendto_one_notice(source_p,
		    ":*** You need oper and nick_changes flag for +s +n");
		source_p->snomask &= ~SNO_NCHANGE;
	}

	if (my_connect && (source_p->umodes & UMODE_ADMIN) &&
	    !IsOperAdmin(source_p))
	{
		sendto_one_notice(source_p,
		    ":*** You need oper and admin privilege for +a");
		source_p->umodes &= ~UMODE_ADMIN;
	}

	if (MyClient(source_p))
		source_p->handler =
		    IsOperGeneral(source_p) ? OPER_HANDLER : CLIENT_HANDLER;

	hook_data_umode_changed hdata = {
		.client     = source_p,
		.oldumodes  = setflags,
		.oldsnomask = setsnomask,
	};
	call_hook(h_umode_changed, &hdata);

	if (!(setflags & UMODE_INVISIBLE) && IsInvisible(source_p))
		Count.invisi++;
	if ((setflags & UMODE_INVISIBLE) && !IsInvisible(source_p))
		Count.invisi--;

	send_umode_out(client_p, source_p, setflags);

	if (showsnomask && my_connect)
		sendto_one_numeric(source_p, RPL_SNOMASK, form_str(RPL_SNOMASK),
		                   construct_snobuf(source_p->snomask));

	return 0;
}

/*
 * send_umode — build the MODE delta string between 'old' and source_p->umodes
 * and optionally send it to client_p.
 *
 * Hot path: called on every mode change propagation.
 */
void __attribute__((hot))
send_umode(struct Client *client_p, struct Client *source_p,
           int old, char *umode_buf)
{
	char *m = umode_buf;
	int what = 0;
	*m = '\0';

	for (int i = 0; i < 128; i++)
	{
		int flag = user_modes[i];
		if (!flag)
			continue;

		if ((flag & old) && !(source_p->umodes & flag))
		{
			if (what != MODE_DEL)
			{
				what = MODE_DEL;
				*m++ = '-';
			}
			*m++ = (char)i;
		}
		else if (!(flag & old) && (source_p->umodes & flag))
		{
			if (what != MODE_ADD)
			{
				what = MODE_ADD;
				*m++ = '+';
			}
			*m++ = (char)i;
		}
	}
	*m = '\0';

	if (*umode_buf && client_p)
		sendto_one(client_p, ":%s MODE %s :%s",
		           source_p->name, source_p->name, umode_buf);
}

/*
 * send_umode_out — propagate a umode change to all linked servers and,
 * for local clients, back to the client itself.
 */
void
send_umode_out(struct Client *client_p, struct Client *source_p, int old)
{
	char buf[BUFSIZE];
	op_dlink_node *ptr;

	send_umode(NULL, source_p, old, buf);

	OP_DLINK_FOREACH(ptr, serv_list.head)
	{
		struct Client *target_p = ptr->data;

		if (target_p != client_p && target_p != source_p && *buf)
			sendto_one(target_p, ":%s MODE %s :%s",
			           get_id(source_p, target_p),
			           get_id(source_p, target_p), buf);
	}

	if (client_p && MyClient(client_p))
		send_umode(client_p, source_p, old, buf);
}

/*
 * user_welcome — send the post-registration numeric burst to a new client.
 */
static void __attribute__((cold))
user_welcome(struct Client *source_p)
{
	const struct Listener *lst = source_p->localClient->listener;

	sendto_one_numeric(source_p, RPL_WELCOME, form_str(RPL_WELCOME),
	                   ServerInfo.network_name, source_p->name);
	sendto_one_numeric(source_p, RPL_YOURHOST, form_str(RPL_YOURHOST),
	                   get_listener_name(lst), ircd_version);
	sendto_one_numeric(source_p, RPL_CREATED, form_str(RPL_CREATED), creation);
	sendto_one_numeric(source_p, RPL_MYINFO, form_str(RPL_MYINFO),
	                   listener_server_name(lst), ircd_version,
	                   umodebuf, cflagsmyinfo);

	show_isupport(source_p);
	show_lusers(source_p);

	/*
	 * When the listener has its own MOTD file, send it in full regardless
	 * of the global short_motd flag — the admin explicitly configured it.
	 * Otherwise honour short_motd as usual.
	 */
	const bool has_listener_motd = (lst != NULL && lst->motd != NULL);

	if (ConfigFileEntry.short_motd && !has_listener_motd)
	{
		sendto_one_notice(source_p,
		    ":*** Notice -- motd was last changed at %s", user_motd_changed);
		sendto_one_notice(source_p,
		    ":*** Notice -- Please read the motd if you haven't read it");

		sendto_one(source_p, form_str(RPL_MOTDSTART),
		           me.name, source_p->name, listener_server_name(lst));
		sendto_one(source_p, form_str(RPL_MOTD),
		           me.name, source_p->name, "*** This is the short motd ***");
		sendto_one(source_p, form_str(RPL_ENDOFMOTD), me.name, source_p->name);
	}
	else
	{
		send_user_motd(source_p);
	}
}

/*
 * oper_up — grant IRC operator status to source_p using the oper_conf block.
 *
 * Sets umodes, snomask, privilege set, updates global counts, propagates the
 * change to the network, and sends confirmation numerics to the client.
 */
void
oper_up(struct Client *source_p, struct oper_conf *oper_p)
{
	unsigned int old         = source_p->umodes;
	unsigned int oldsnomask  = source_p->snomask;

	SetOper(source_p);

	if (oper_p->umodes)
		source_p->umodes |= oper_p->umodes;
	else if (ConfigFileEntry.oper_umodes)
		source_p->umodes |= ConfigFileEntry.oper_umodes;
	else
		source_p->umodes |= DEFAULT_OPER_UMODES;

	if (oper_p->snomask)
	{
		source_p->snomask |= oper_p->snomask;
		source_p->umodes  |= UMODE_SERVNOTICE;
	}
	else if (source_p->umodes & UMODE_SERVNOTICE)
	{
		source_p->snomask |= ConfigFileEntry.oper_snomask
		                     ? ConfigFileEntry.oper_snomask
		                     : DEFAULT_OPER_SNOMASK;
	}

	Count.oper++;

	SetExtendChans(source_p);
	SetExemptKline(source_p);

	source_p->user->opername = op_strdup(oper_p->name);
	source_p->user->privset  = privilegeset_ref(oper_p->privset);

	op_dlinkAddAlloc(source_p, &local_oper_list);
	op_dlinkAddAlloc(source_p, &oper_list);

	if (IsOperAdmin(source_p))
		source_p->umodes |= UMODE_ADMIN;
	if (!IsOperN(source_p))
		source_p->snomask &= ~SNO_NCHANGE;
	if ((ConfigFileEntry.oper_only_umodes & UMODE_SERVNOTICE) &&
	    !HasPrivilege(source_p, "mode:servnotice"))
	{
		source_p->umodes  &= ~UMODE_SERVNOTICE;
		source_p->snomask  = 0;
	}

	hook_data_umode_changed hdata = {
		.client     = source_p,
		.oldumodes  = old,
		.oldsnomask = oldsnomask,
	};
	call_hook(h_umode_changed, &hdata);

	source_p->handler =
	    IsOperGeneral(source_p) ? OPER_HANDLER : CLIENT_HANDLER;

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	    "%s (%s!%s@%s) is now an operator",
	    oper_p->name, source_p->name, source_p->username, source_p->host);

	/*
	 * During initial registration (preClient still set), EUID has not yet
	 * been sent to the network.  Emitting OPER or MODE now would arrive at
	 * remote servers before they know about this UID, triggering an
	 * "Unknown Client" kill.  register_local_user() calls introduce_client()
	 * immediately after oper_up() returns and will send OPER once EUID has
	 * been announced.
	 */
	if (source_p->preClient == NULL)
	{
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
		              ":%s OPER %s %s",
		              use_id(source_p), oper_p->name, oper_p->privset->name);

		if (!(old & UMODE_INVISIBLE) && IsInvisible(source_p))
			Count.invisi++;
		if ((old & UMODE_INVISIBLE) && !IsInvisible(source_p))
			Count.invisi--;

		send_umode_out(NULL, source_p, old);
	}
	else
	{
		if (!(old & UMODE_INVISIBLE) && IsInvisible(source_p))
			Count.invisi++;
		if ((old & UMODE_INVISIBLE) && !IsInvisible(source_p))
			Count.invisi--;
	}

	/*
	 * Send the initial MODE string to the local client.
	 *
	 * When oper_up() is called during connection registration (the SASL
	 * pre-auth path in register_local_user), preClient is still non-NULL.
	 * In that case we use old=0 so the client receives its COMPLETE mode
	 * set in one line — including any umodes that were set before oper_up
	 * ran (e.g. UMODE_SSLCLIENT for TLS connections).  introduce_client()
	 * will then skip its own local MODE send to avoid the duplicate.
	 *
	 * When called mid-session (OPER command, CHALLENGE, IDENTIFY), preClient
	 * is NULL and we use the real delta so the client only sees newly-added
	 * modes.
	 */
	if (MyConnect(source_p))
	{
		char local_buf[BUFSIZE];
		int  local_old = (source_p->preClient != NULL) ? 0 : old;
		send_umode(source_p, source_p, local_old, local_buf);
	}
	sendto_one_numeric(source_p, RPL_SNOMASK, form_str(RPL_SNOMASK),
	                   construct_snobuf(source_p->snomask));
	sendto_one(source_p, form_str(RPL_YOUREOPER), me.name, source_p->name);
	sendto_one_notice(source_p, ":*** Oper privilege set is %s",
	                  oper_p->privset->name);
	sendto_one_notice(source_p, ":*** Oper privs are %s",
	                  oper_p->privset->privs);
	send_oper_motd(source_p);
}

/*
 * find_umode_slot — allocate the next free umode bit.
 *
 * Scans user_modes[] to build a mask of all currently claimed bits, then
 * returns the lowest bit not present in that mask, or 0 if all 32 bits are
 * exhausted.
 */
unsigned int
find_umode_slot(void)
{
	unsigned int all_umodes = 0;

	for (int i = 0; i < 128; i++)
		all_umodes |= user_modes[i];

	unsigned int my_umode;
	for (my_umode = 1; my_umode && (all_umodes & my_umode); my_umode <<= 1)
		;

	return my_umode;
}

/*
 * construct_umodebuf — rebuild the global umode string (umodebuf) and track
 * orphaned modes.
 *
 * Called after any module load or unload that changes user_modes[].
 * If a slot transitions from non-zero to zero the flag is marked as orphaned
 * so existing users retain it but it cannot be newly set.
 */
void
construct_umodebuf(void)
{
	static int prev_user_modes[128];
	char *ptr = umodebuf;
	*ptr = '\0';

	for (int i = 0; i < 128; i++)
	{
		if (prev_user_modes[i] != 0 && prev_user_modes[i] != user_modes[i])
		{
			if (user_modes[i] == 0)
			{
				orphaned_umodes |= prev_user_modes[i];
				sendto_realops_snomask(SNO_DEBUG, L_ALL,
				    "Umode +%c is now orphaned", i);
			}
			else
			{
				orphaned_umodes &= ~prev_user_modes[i];
				sendto_realops_snomask(SNO_DEBUG, L_ALL,
				    "Orphaned umode +%c is picked up by module", i);
			}
			/* Preserve the slot value — prevents double-transitions. */
			user_modes[i] = prev_user_modes[i];
		}
		else
		{
			prev_user_modes[i] = user_modes[i];
		}

		if (user_modes[i])
			*ptr++ = (char)i;
	}
	*ptr = '\0';
}

/*
 * change_nick_user_host — atomically update a client's nick, user, and host.
 *
 * Sends the appropriate QUIT + re-JOIN + optional CHGHOST messages to local
 * clients in channels the target shares, then updates the target's own
 * nick/user/host fields and all hash tables.
 */
void
change_nick_user_host(struct Client *target_p, const char *nick,
                      const char *user, const char *host,
                      int newts, const char *format, ...)
{
	int changed      = irccmp(target_p->name, nick);
	int changed_case = strcmp(target_p->name, nick);
	int do_qjm       = irccmp(target_p->username, user) ||
	                    irccmp(target_p->host, host);
	op_dlink_node *ptr;

	if (changed)
	{
		target_p->tsinfo = newts;
		monitor_signoff(target_p);
	}
	invalidate_bancache_user(target_p);

	if (do_qjm)
	{
		char reason[256];
		va_list ap;
		va_start(ap, format);
		vsnprintf(reason, sizeof reason, format, ap);
		va_end(ap);

		sendto_common_channels_local_butone(target_p, NOCAPS, CLICAP_CHGHOST,
		    ":%s!%s@%s QUIT :%s",
		    target_p->name, target_p->username, target_p->host, reason);

		OP_DLINK_FOREACH(ptr, target_p->user->channel.head)
		{
			struct membership *mscptr = ptr->data;
			struct Channel    *chptr  = mscptr->chptr;
			char mode[10];
			char modeval[NICKLEN * 2 + 2];
			char *mptr = mode;

			modeval[0] = '\0';

			if (is_chanop(mscptr))
			{
				*mptr++ = 'o';
				op_strlcat(modeval, nick, sizeof modeval);
				op_strlcat(modeval, " ", sizeof modeval);
			}
			if (is_voiced(mscptr))
			{
				*mptr++ = 'v';
				op_strlcat(modeval, nick, sizeof modeval);
			}
			*mptr = '\0';

			sendto_channel_local_with_capability_butone(target_p, ALL_MEMBERS,
			    NOCAPS, CLICAP_EXTENDED_JOIN | CLICAP_CHGHOST, chptr,
			    ":%s!%s@%s JOIN %s", nick, user, host, chptr->chname);

			sendto_channel_local_with_capability_butone(target_p, ALL_MEMBERS,
			    CLICAP_EXTENDED_JOIN, CLICAP_CHGHOST, chptr,
			    ":%s!%s@%s JOIN %s %s :%s",
			    nick, user, host, chptr->chname,
			    EmptyString(target_p->user->suser) ? "*" : target_p->user->suser,
			    target_p->info);

			if (*mode)
				sendto_channel_local_with_capability_butone(target_p, ALL_MEMBERS,
				    NOCAPS, CLICAP_CHGHOST, chptr,
				    ":%s MODE %s +%s %s",
				    target_p->servptr->name, chptr->chname, mode, modeval);
		}

		/* Re-send AWAY to away-notify clients. */
		if (target_p->user->away)
			sendto_common_channels_local_butone(target_p, CLICAP_AWAY_NOTIFY,
			    CLICAP_CHGHOST, ":%s!%s@%s AWAY :%s",
			    nick, user, host, target_p->user->away);

		sendto_common_channels_local_butone(target_p, CLICAP_CHGHOST, NOCAPS,
		    ":%s!%s@%s CHGHOST %s %s",
		    target_p->name, target_p->username, target_p->host, user, host);

		if (MyClient(target_p) && changed_case)
			sendto_one(target_p, ":%s!%s@%s NICK %s",
			           target_p->name, user, host, nick);

		if (MyConnect(target_p))
		{
			if (changed)
				sendto_realops_snomask(SNO_NCHANGE, L_ALL,
				    "Nick change: From %s to %s [%s@%s -> %s@%s]",
				    target_p->name, nick,
				    target_p->username, target_p->host, user, host);
			else
				sendto_realops_snomask(SNO_NCHANGE, L_ALL,
				    "Host/ident change: %s [%s@%s -> %s@%s]",
				    nick, target_p->username, target_p->host, user, host);
		}
	}
	else if (changed_case)
	{
		sendto_common_channels_local(target_p, NOCAPS, NOCAPS,
		    ":%s!%s@%s NICK :%s",
		    target_p->name, user, host, nick);

		if (MyConnect(target_p))
			sendto_realops_snomask(SNO_NCHANGE, L_ALL,
			    "Nick change: From %s to %s [%s@%s]",
			    target_p->name, nick, target_p->username, target_p->host);
	}

	if (user != target_p->username)
		op_strlcpy(target_p->username, user, sizeof target_p->username);

	op_strlcpy(target_p->host, host, sizeof target_p->host);

	if (changed)
		whowas_add_history(target_p, 1);

	del_from_client_hash(target_p->name, target_p);
	op_strlcpy(target_p->name, nick, NICKLEN);
	add_to_client_hash(target_p->name, target_p);

	if (changed)
	{
		monitor_signon(target_p);
		del_all_accepts(target_p);
	}
}
