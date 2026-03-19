/*
 * ircd/discordproc.c - Discord bridge helper process management
 *
 * Copyright (c) 2024-2026 ophion contributors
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

/*
 * Overview
 * --------
 * discordproc manages the discordd helper process and bridges messages
 * between the Discord Gateway and Ophion's internal channel/user machinery.
 *
 * Each Discord user that speaks in a bridged channel is represented in IRC
 * as a "phantom" local client (nick!discord@discord.invalid).  Phantom
 * clients are created on first message and removed when the module is
 * unloaded or when explicitly cleaned up.
 *
 * Message routing:
 *   Discord -> IRC:  discordd sends a 'P' line; we find or create the
 *                    phantom client, then PRIVMSG the mapped IRC channel.
 *   IRC -> Discord:  h_privmsg_channel hook fires; if the target channel
 *                    is bridged and the sender is not a phantom, we forward
 *                    the text to discordd with an 'M' command.
 */

#include "stdinc.h"
#include "op_lib.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "hook.h"
#include "ircd.h"
#include "ircd_defs.h"
#include "logger.h"
#include "modules.h"
#include "newconf.h"
#include "defaults.h"
#include "msgbuf.h"
#include "parse.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"
#include "discordproc.h"

#include <errno.h>
#include <stdio.h>

/* -------------------------------------------------------------------------
 * Module-level state
 * ---------------------------------------------------------------------- */

struct DiscordConfig discord_config;
op_helper *discord_helper = NULL;

/* nick -> struct Client* for every active phantom. */
static op_dictionary *phantom_by_nick = NULL;

/* discord_user_id -> struct Client* for every active phantom. */
static op_dictionary *phantom_by_uid = NULL;

/* discord_channel_id -> irc_channel_name  (char* -> char*) */
static op_dictionary *discord_to_irc = NULL;

/* irc_channel_name -> discord_channel_id (char* -> char*) */
static op_dictionary *irc_to_discord = NULL;

/*
 * discord_user_id -> NickServ account name (heap strings, both sides).
 * Populated by h_account_login; persisted across restarts in
 * IRCD_PATH_ETC/discord_accounts.db.
 */
static op_dictionary *discord_account_cache = NULL;

static char *discordd_path = NULL;

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

static int  start_discordd(void);
static void parse_discordd_reply(op_helper *helper);
static void restart_discordd_cb(op_helper *helper);
static void discord_configure(void);
static struct Client *discord_find_or_create_phantom(const char *nick,
						     const char *user_id);
static void discord_phantom_join_channel(struct Client *phantom,
					 const char *chname);
static void discord_exit_all_phantoms(void);
static void hook_discord_privmsg(void *vdata);
static void hook_discord_tagmsg(void *vdata);
static void hook_discord_account_login(void *vdata);
static void load_discord_accounts(void);
static void save_discord_accounts(void);

/* -------------------------------------------------------------------------
 * Percent-encoding helpers
 * ---------------------------------------------------------------------- */

/*
 * pct_encode - percent-encode a string for safe transport in our line
 * protocol.  Only spaces, newlines, carriage returns, and '%' itself are
 * encoded; everything else is left as-is.
 */
static void
pct_encode(const char *src, char *dst, size_t dstsz)
{
	size_t out = 0;

	while (*src && out + 4 < dstsz)
	{
		unsigned char ch = (unsigned char)*src;
		if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '%')
		{
			dst[out++] = '%';
			dst[out++] = "0123456789ABCDEF"[ch >> 4];
			dst[out++] = "0123456789ABCDEF"[ch & 0xF];
		}
		else
		{
			dst[out++] = ch;
		}
		src++;
	}
	dst[out] = '\0';
}

static int
hex_val(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return 0;
}

/*
 * pct_decode - decode a percent-encoded string in place.
 */
static void
pct_decode(char *s)
{
	char *rd = s, *wr = s;

	while (*rd)
	{
		if (*rd == '%' && rd[1] && rd[2])
		{
			*wr++ = (char)((hex_val(rd[1]) << 4) | hex_val(rd[2]));
			rd += 3;
		}
		else
		{
			*wr++ = *rd++;
		}
	}
	*wr = '\0';
}

/*
 * strip_control_chars - replace any character < 0x20 or == 0x7F in-place
 * with a space.  Called after pct_decode() to prevent IRC protocol injection:
 * pct_decode intentionally restores %0A→'\n', %0D→'\r', %00→'\0', etc.,
 * which would break the line-oriented IRC protocol if fed into sendto_one /
 * sendto_channel_local unfiltered.  NUL bytes are replaced with spaces rather
 * than truncating, so the full (sanitised) message is delivered.
 */
static void
strip_control_chars(char *s)
{
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c < 0x20 || c == 0x7F)
			*s = ' ';
	}
}

/* -------------------------------------------------------------------------
 * Nick sanitisation
 * ---------------------------------------------------------------------- */

/*
 * discord_sanitise_nick - turn a Discord username into a valid IRC nick.
 * Spaces become underscores; non-ASCII and characters not valid in IRC
 * nicks are stripped.  The result is at most DISCORD_NICK_LEN chars.
 */
static void
discord_sanitise_nick(const char *src, char *dst, size_t dstsz)
{
	size_t max = dstsz - 1;
	size_t out = 0;

	if (max > DISCORD_NICK_LEN)
		max = DISCORD_NICK_LEN;

	/* A nick must not start with a digit or '-'. */
	if (*src == '-' || (*src >= '0' && *src <= '9'))
		dst[out++] = '_';

	while (*src && out < max)
	{
		unsigned char ch = (unsigned char)*src;
		if (ch == ' ')
			dst[out++] = '_';
		else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
			 (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
			 ch == '[' || ch == ']' || ch == '\\' || ch == '`' ||
			 ch == '^' || ch == '{' || ch == '|' || ch == '}')
			dst[out++] = ch;
		/* else skip */
		src++;
	}

	if (out == 0)
	{
		op_strlcpy(dst, "Discord_User", dstsz);
		return;
	}
	dst[out] = '\0';
}

/* -------------------------------------------------------------------------
 * Channel map helpers
 * ---------------------------------------------------------------------- */

static void
build_channel_maps(void)
{
	op_dlink_node *ptr;

	/* Tear down old maps */
	if (discord_to_irc)
		op_dictionary_destroy(discord_to_irc, NULL, NULL);
	if (irc_to_discord)
		op_dictionary_destroy(irc_to_discord, NULL, NULL);

	discord_to_irc = op_dictionary_create("discord->irc channel map",
					      op_dict_strcasecmp);
	irc_to_discord = op_dictionary_create("irc->discord channel map",
					      op_dict_strcasecmp);

	OP_DLINK_FOREACH(ptr, discord_config.channel_maps.head)
	{
		struct DiscordChannelMap *map = ptr->data;
		op_dictionary_add(discord_to_irc,
				  map->discord_channel_id,
				  map->irc_channel);
		op_dictionary_add(irc_to_discord,
				  map->irc_channel,
				  map->discord_channel_id);
	}
}

/* -------------------------------------------------------------------------
 * Helper process management
 * ---------------------------------------------------------------------- */

static int
start_discordd(void)
{
	char fullpath[PATH_MAX + 1];
#ifdef _WIN32
	const char *suffix = ".exe";
#else
	const char *suffix = "";
#endif

	if (discordd_path == NULL)
	{
		snprintf(fullpath, sizeof(fullpath), "%s%cdiscordd%s",
			 ircd_paths[IRCD_PATH_LIBEXEC],
			 OP_PATH_SEPARATOR, suffix);

		if (access(fullpath, X_OK) == -1)
		{
			snprintf(fullpath, sizeof(fullpath),
				 "%s%cbin%cdiscordd%s",
				 ConfigFileEntry.dpath,
				 OP_PATH_SEPARATOR,
				 OP_PATH_SEPARATOR, suffix);

			if (access(fullpath, X_OK) == -1)
			{
				ierror("Unable to find discordd in %s or %s/bin",
				       ircd_paths[IRCD_PATH_LIBEXEC],
				       ConfigFileEntry.dpath);
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
					"Unable to find discordd in %s or %s/bin",
					ircd_paths[IRCD_PATH_LIBEXEC],
					ConfigFileEntry.dpath);
				return 1;
			}
		}
		discordd_path = op_strdup(fullpath);
	}

	discord_helper = op_helper_start("discordd", discordd_path,
					 parse_discordd_reply,
					 restart_discordd_cb);
	if (discord_helper == NULL)
	{
		ierror("Unable to start discordd helper: %s", strerror(errno));
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Unable to start discordd helper: %s", strerror(errno));
		return 1;
	}

	ilog(L_MAIN, "discordd helper started");
	sendto_realops_snomask(SNO_GENERAL, L_ALL, "discordd helper started");
	op_helper_run(discord_helper);

	/* Send initial configuration to the daemon. */
	discord_configure();
	return 0;
}

static void
restart_discordd_cb(op_helper *helper)
{
	(void)helper;
	discord_exit_all_phantoms();
	discord_helper = NULL;
	ilog(L_MAIN, "discordd helper died; restarting");
	sendto_realops_snomask(SNO_GENERAL, L_ALL,
			       "discordd helper died; restarting");
	start_discordd();
}

/*
 * discord_configure - send token + guild_id to discordd after (re)start
 * or rehash.
 */
static void
discord_configure(void)
{
	op_dlink_node *ptr;

	if (discord_helper == NULL || !discord_config.enabled)
		return;

	if (EmptyString(discord_config.token) ||
	    EmptyString(discord_config.guild_id))
		return;

	op_helper_write(discord_helper, "C %s %s",
			discord_config.token,
			discord_config.guild_id);

	/* Send all channel mappings. */
	OP_DLINK_FOREACH(ptr, discord_config.channel_maps.head)
	{
		struct DiscordChannelMap *map = ptr->data;
		op_helper_write(discord_helper, "B %s %s",
				map->discord_channel_id,
				map->irc_channel);
	}
}

/* -------------------------------------------------------------------------
 * Phantom client management
 * ---------------------------------------------------------------------- */

/*
 * discord_find_or_create_phantom - look up (or create) a phantom IRC client
 * for the given Discord user.
 */
static struct Client *
discord_find_or_create_phantom(const char *nick, const char *user_id)
{
	char safe_nick[NICKLEN + 1];
	char uid_buf[DISCORD_SNOWFLAKE_LEN + 1];
	int suffix = 0;

	/* Guard: me.serv is NULL until server identity is fully established.
	 * Dereferencing it during early startup would crash the server. */
	if (me.serv == NULL)
		return NULL;

	/* Have we seen this Discord user before? */
	struct Client *client_p = op_dictionary_retrieve(phantom_by_uid, user_id);
	if (client_p != NULL)
		return client_p;

	/* Sanitise nick and ensure uniqueness. */
	discord_sanitise_nick(nick, safe_nick, sizeof(safe_nick));

	/* If the nick is already taken, append a numeric suffix. */
	while (find_client(safe_nick) != NULL)
	{
		if (suffix > 999)
		{
			ilog(L_MAIN, "discord: could not find unique nick for %s", nick);
			return NULL;
		}
		discord_sanitise_nick(nick, safe_nick, sizeof(safe_nick) - 4);
		snprintf(safe_nick + strlen(safe_nick),
			 sizeof(safe_nick) - strlen(safe_nick),
			 "_%d", ++suffix);
	}

	op_strlcpy(uid_buf, user_id, sizeof(uid_buf));

	/* Allocate the client. */
	client_p = make_client(NULL);

	op_strlcpy(client_p->name, safe_nick, sizeof(client_p->name));
	op_strlcpy(client_p->username, "discord", USERLEN + 1);
	op_strlcpy(client_p->host, "discord.invalid", HOSTLEN + 1);
	op_strlcpy(client_p->orighost, "discord.invalid", HOSTLEN + 1);
	/*
	 * Store the Discord snowflake in sockhost.  Phantoms have no real IP,
	 * and sockhost is included in WHOIS "Actual IP" only for opers, so
	 * using it for the Discord user ID is safe.  The account-login hook
	 * uses this field to map the phantom back to its Discord UID.
	 */
	op_strlcpy(client_p->sockhost, uid_buf, HOSTIPLEN + 1);
	op_strlcpy(client_p->info, "Discord User", REALLEN + 1);

	client_p->tsinfo = op_current_time();
	client_p->hopcount = 0;

	struct User *user = make_user(client_p);
	(void)user;

	/* Assign a server-unique UID. */
	op_strlcpy(client_p->id, generate_uid(), sizeof(client_p->id));
	add_to_id_hash(client_p->id, client_p);
	add_to_client_hash(safe_nick, client_p);
	add_to_hostname_hash("discord.invalid", client_p);

	/* Promote from unknown_list to lclient_list and mark as Client. */
	op_dlinkMoveNode(&client_p->localClient->tnode,
			 &unknown_list, &lclient_list);
	SetClient(client_p);

	/* Attach to this server. */
	client_p->servptr = &me;
	op_dlinkAdd(client_p, &client_p->lnode, &me.serv->users);

	if (++Count.total > Count.max_tot)
		Count.max_tot = Count.total;
	Count.totalrestartcount++;

	/* Mark as a service so most spam/flood guards ignore it. */
	client_p->flags |= FLAGS_SERVICE;

	/*
	 * If this Discord user has previously identified to NickServ, pre-set
	 * their suser field before introduction.  This causes the UID burst to
	 * carry the account name, so Atheme/services sees them as identified
	 * from the moment they appear — enabling ChanServ auto-op/voice on
	 * channel join without requiring them to identify again.
	 *
	 * Services are optional: if the cache is empty or the user has never
	 * identified, suser remains empty and services simply won't auto-op.
	 */
	{
		const char *cached_account = NULL;
		if (discord_account_cache != NULL)
			cached_account = op_dictionary_retrieve(discord_account_cache,
								uid_buf);
		if (cached_account != NULL)
			op_strlcpy(client_p->user->suser, cached_account,
				   sizeof(client_p->user->suser));
	}

	/* Announce to the network. */
	introduce_client(&me, client_p, client_p->user, safe_nick, 1);

	/* Register in our own dictionaries. */
	op_dictionary_add(phantom_by_nick, safe_nick, client_p);
	op_dictionary_add(phantom_by_uid, uid_buf, client_p);

	ilog(L_MAIN, "discord: introduced phantom %s (uid %s)",
	     safe_nick, user_id);
	return client_p;
}

/*
 * discord_phantom_join_channel - join a phantom client to an IRC channel
 * if not already a member.
 */
static void
discord_phantom_join_channel(struct Client *phantom, const char *chname)
{
	bool isnew;

	struct Channel *existing = find_channel(chname);
	if (existing != NULL &&
	    find_channel_membership(existing, phantom) != NULL)
		return; /* already joined */

	struct Channel *chptr = get_or_create_channel(phantom, chname, &isnew);
	if (chptr == NULL)
		return;

	add_user_to_channel(chptr, phantom, 0);
	send_channel_join(chptr, phantom);

	sendto_server(phantom, chptr, CAP_TS6, NOCAPS,
		      ":%s JOIN %ld %s +",
		      phantom->id, (long)chptr->channelts, chptr->chname);
}

/*
 * discord_exit_all_phantoms - QUIT all phantom clients (called on shutdown
 * or module unload).
 */
static void
discord_exit_all_phantoms(void)
{
	struct Client *client_p;
	op_dictionary_iter iter;

	if (phantom_by_uid == NULL)
		return;

	OP_DICTIONARY_FOREACH(client_p, &iter, phantom_by_uid)
	{
		exit_client(client_p, client_p, &me, "Discord bridge shutdown");
	}

	op_dictionary_destroy(phantom_by_uid, NULL, NULL);
	op_dictionary_destroy(phantom_by_nick, NULL, NULL);
	phantom_by_uid = op_dictionary_create("discord uid->client",
					      op_dict_strcasecmp);
	phantom_by_nick = op_dictionary_create("discord nick->client",
					       op_dict_strcasecmp);
}

/* -------------------------------------------------------------------------
 * Parsing replies from discordd
 * ---------------------------------------------------------------------- */

typedef void (*discord_handler_fn)(char **argv, int parc);

/* G <guild_name_pct>
 * Gateway READY — Discord connection established. */
static void
handle_discordd_G(char **argv, int parc)
{
	char guild[BUFSIZE];
	if (parc < 2) return;
	op_strlcpy(guild, argv[1], sizeof(guild));
	pct_decode(guild);
	strip_control_chars(guild);
	ilog(L_MAIN, "discord: gateway ready (guild: %s)", guild);
	sendto_realops_snomask(SNO_GENERAL, L_ALL,
		"Discord bridge: connected to guild \"%s\"", guild);
}

/* P <channel_id> <user_id> <nick> <msgid> :<text_pct>
 * Discord message received. */
static void
handle_discordd_P(char **argv, int parc)
{
	char decoded[BUFSIZE];

	if (parc < 6) return;
	const char *channel_id = argv[1];
	const char *user_id    = argv[2];
	const char *nick       = argv[3];
	/* argv[4] is the Discord msgid — reserved for future use */
	const char *text       = argv[5];

	const char *irc_channel = op_dictionary_retrieve(discord_to_irc, channel_id);
	if (irc_channel == NULL) return;

	struct Client *phantom = discord_find_or_create_phantom(nick, user_id);
	if (phantom == NULL) return;

	discord_phantom_join_channel(phantom, irc_channel);

	op_strlcpy(decoded, text, sizeof(decoded));
	pct_decode(decoded);
	strip_control_chars(decoded);

	struct Channel *chptr = find_channel(irc_channel);
	if (chptr == NULL) return;

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
		":%s!%s@%s PRIVMSG %s :%s",
		phantom->name, phantom->username,
		phantom->host, chptr->chname, decoded);

	sendto_server(phantom, chptr, CAP_TS6, NOCAPS,
		":%s PRIVMSG %s :%s",
		phantom->id, chptr->chname, decoded);
}

/* Y <channel_id> <user_id> <nick_pct>
 * Discord user started typing — relay as draft/typing TAGMSG. */
static void
handle_discordd_Y(char **argv, int parc)
{
	if (parc < 4) return;
	const char *channel_id = argv[1];
	const char *user_id    = argv[2];
	const char *nick       = argv[3];

	const char *irc_channel = op_dictionary_retrieve(discord_to_irc, channel_id);
	if (irc_channel == NULL) return;

	struct Channel *chptr = find_channel(irc_channel);
	if (chptr == NULL) return;

	struct Client *phantom = discord_find_or_create_phantom(nick, user_id);
	if (phantom == NULL) return;

	discord_phantom_join_channel(phantom, irc_channel);

	/* Deliver "@+draft/typing=active :nick!user@host TAGMSG #chan"
	 * to every local member that negotiated message-tags. */
	sendto_channel_local_with_capability(NULL, ALL_MEMBERS,
		CLICAP_MESSAGE_TAGS, 0, chptr,
		"@+draft/typing=active :%s!%s@%s TAGMSG %s",
		phantom->name, phantom->username,
		phantom->host, chptr->chname);
}

/* D <channel_id> <msgid>
 * Discord message deleted — emit a NOTICE to the IRC channel. */
static void
handle_discordd_D(char **argv, int parc)
{
	if (parc < 3) return;
	const char *irc_channel = op_dictionary_retrieve(discord_to_irc, argv[1]);
	if (irc_channel == NULL) return;

	struct Channel *chptr = find_channel(irc_channel);
	if (chptr == NULL) return;

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
		":%s NOTICE %s :[Discord] (a message was deleted)",
		me.name, chptr->chname);
}

/* E <channel_id> <msgid> <user_id> <nick_pct> :<new_text_pct>
 * Discord message edited — emit a NOTICE showing the new text. */
static void
handle_discordd_E(char **argv, int parc)
{
	char decoded[BUFSIZE];

	if (parc < 6) return;
	const char *channel_id = argv[1];
	/* argv[2] is the msgid */
	const char *user_id    = argv[3];
	const char *nick       = argv[4];
	const char *new_text   = argv[5];

	const char *irc_channel = op_dictionary_retrieve(discord_to_irc, channel_id);
	if (irc_channel == NULL) return;

	struct Channel *chptr = find_channel(irc_channel);
	if (chptr == NULL) return;

	struct Client *phantom = discord_find_or_create_phantom(nick, user_id);
	if (phantom == NULL) return;

	op_strlcpy(decoded, new_text, sizeof(decoded));
	pct_decode(decoded);
	strip_control_chars(decoded);

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
		":%s!%s@%s NOTICE %s :[edit] %s",
		phantom->name, phantom->username,
		phantom->host, chptr->chname, decoded);
}

/* I <channel_id> <user_id> <nick_pct> :<identify_args_pct>
 * Discord user issued "!identify [account] password".
 * Relay the args to NickServ as PRIVMSG IDENTIFY.
 * Services are optional: silently dropped if NickServ is absent. */
static void
handle_discordd_I(char **argv, int parc)
{
	char decoded_args[BUFSIZE];

	if (parc < 5) return;
	const char *channel_id    = argv[1];
	const char *user_id       = argv[2];
	const char *nick          = argv[3];
	const char *identify_args = argv[4];

	const char *irc_channel = op_dictionary_retrieve(discord_to_irc, channel_id);
	if (irc_channel == NULL) return;

	struct Client *phantom = discord_find_or_create_phantom(nick, user_id);
	if (phantom == NULL) return;

	discord_phantom_join_channel(phantom, irc_channel);

	struct Client *ns_p = find_named_client("NickServ");
	if (ns_p == NULL)
	{
		ilog(L_MAIN,
		     "discord: !identify from %s ignored: NickServ not present",
		     user_id);
		return;
	}

	op_strlcpy(decoded_args, identify_args, sizeof(decoded_args));
	pct_decode(decoded_args);
	strip_control_chars(decoded_args);  /* prevent IRC command injection via %0A etc. */

	sendto_one(ns_p->from, ":%s PRIVMSG %s :IDENTIFY %s",
		   use_id(phantom), use_id(ns_p), decoded_args);
}

/* W <level> :<message_pct>
 * Warning/log message from discordd. */
static void
handle_discordd_W(char **argv, int parc)
{
	char msg[BUFSIZE];

	if (parc < 3) return;
	op_strlcpy(msg, argv[2], sizeof(msg));
	pct_decode(msg);
	strip_control_chars(msg);
	switch (argv[1][0])
	{
	case 'C':
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Discord bridge [CRIT]: %s", msg);
		ilog(L_MAIN, "discord [CRIT]: %s", msg);
		break;
	case 'W':
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Discord bridge [WARN]: %s", msg);
		ilog(L_MAIN, "discord [warn]: %s", msg);
		break;
	case 'I':
		ilog(L_MAIN, "discord [info]: %s", msg);
		break;
	default:
		ilog(L_MAIN, "discord [debug]: %s", msg);
		break;
	}
}

/* Dispatch table indexed by the first character of the command token.
 * All unset entries are NULL (zero-initialised). */
static const discord_handler_fn discord_handlers[256] = {
	['D'] = handle_discordd_D,
	['E'] = handle_discordd_E,
	['G'] = handle_discordd_G,
	['I'] = handle_discordd_I,
	['P'] = handle_discordd_P,
	['W'] = handle_discordd_W,
	['Y'] = handle_discordd_Y,
};

static void
parse_discordd_reply(op_helper *helper)
{
	char buf[READBUF_SIZE];
	int len;

	/* Leave one byte spare for the NUL terminator so buf[len] is always
	 * within bounds even when the helper fills the buffer completely. */
	while ((len = op_helper_read(helper, buf, sizeof(buf) - 1)) > 0)
	{
		buf[len] = '\0';
		char *argv[MAXPARA + 1];
		int parc = op_string_to_array(buf, argv, MAXPARA);
		if (parc < 1 || argv[0] == NULL || argv[0][0] == '\0')
			continue;

		discord_handler_fn fn = discord_handlers[(unsigned char)argv[0][0]];
		if (fn != NULL)
			fn(argv, parc);
		else
			ilog(L_MAIN, "discord: unknown reply '%c'", argv[0][0]);
	}
}

/* -------------------------------------------------------------------------
 * h_privmsg_channel hook — forward IRC messages to Discord
 * ---------------------------------------------------------------------- */

static void
hook_discord_privmsg(void *vdata)
{
	hook_data_privmsg_channel *data = vdata;
	char encoded[BUFSIZE];

	if (data->approved != 0)
		return; /* message was blocked upstream */

	/* Don't echo phantom-originated messages back to Discord. */
	if (data->source_p->flags & FLAGS_SERVICE)
		return;

	if (irc_to_discord == NULL)
		return;

	const char *discord_channel_id = op_dictionary_retrieve(irc_to_discord,
							data->chptr->chname);
	if (discord_channel_id == NULL)
		return;

	pct_encode(data->text, encoded, sizeof(encoded));
	discord_send_message(discord_channel_id, data->source_p->name,
			     encoded);
}

/* -------------------------------------------------------------------------
 * h_tagmsg_channel hook — forward IRC typing indicators to Discord
 * ---------------------------------------------------------------------- */

/*
 * hook_discord_tagmsg - called when any local client sends TAGMSG to a
 * channel.  If the tag includes "+draft/typing" and the channel is bridged,
 * forward a typing indicator to Discord.
 *
 * g_client_msgbuf is still set to the incoming message when this fires,
 * so we can inspect its tags directly.
 */
static void
hook_discord_tagmsg(void *vdata)
{
	hook_data_channel_activity *data = vdata;
	struct Client *source_p = data->client;
	struct Channel *chptr = data->chptr;

	/* Don't relay phantom-originated tags back to Discord. */
	if (source_p->flags & FLAGS_SERVICE)
		return;

	if (irc_to_discord == NULL)
		return;

	const char *discord_channel_id = op_dictionary_retrieve(irc_to_discord,
							chptr->chname);
	if (discord_channel_id == NULL)
		return;

	if (g_client_msgbuf == NULL)
		return;

	for (size_t idx = 0; idx < g_client_msgbuf->n_tags; idx++)
	{
		const char *key = g_client_msgbuf->tags[idx].key;
		const char *val = g_client_msgbuf->tags[idx].value;

		if (key == NULL || strcmp(key, "+draft/typing") != 0)
			continue;

		/* "done" means the user stopped typing — nothing to relay. */
		if (val != NULL && strcmp(val, "done") == 0)
			break;

		discord_send_typing(discord_channel_id);
		break;
	}
}

/* -------------------------------------------------------------------------
 * NickServ account persistence — discord_accounts.db
 *
 * Format: one entry per line: <discord_uid>\t<account_name>
 * Lines starting with '#' are comments.
 * ---------------------------------------------------------------------- */

static int
save_account_cb(op_dictionary_element *elem, void *privdata)
{
	FILE *fp = privdata;
	fprintf(fp, "%s\t%s\n",
		(const char *)elem->key,
		(const char *)elem->data);
	return 0;
}

static void
save_discord_accounts(void)
{
	char path[PATH_MAX];

	if (discord_account_cache == NULL)
		return;

	snprintf(path, sizeof(path), "%s/discord_accounts.db",
		 ircd_paths[IRCD_PATH_ETC]);

	FILE *fp = fopen(path, "w");
	if (fp == NULL)
	{
		ilog(L_MAIN, "discord: could not write %s: %s",
		     path, strerror(errno));
		return;
	}
	fprintf(fp, "# discord_accounts.db — auto-generated by Ophion\n");
	fprintf(fp, "# discord_snowflake<TAB>nickserv_account\n");
	op_dictionary_foreach(discord_account_cache, save_account_cb, fp);
	fclose(fp);
}

static void
load_discord_accounts(void)
{
	char path[PATH_MAX];
	char line[512];

	if (discord_account_cache == NULL)
		return;

	snprintf(path, sizeof(path), "%s/discord_accounts.db",
		 ircd_paths[IRCD_PATH_ETC]);

	FILE *fp = fopen(path, "r");
	if (fp == NULL)
		return;   /* file doesn't exist yet — that's fine */

	while (fgets(line, sizeof(line), fp) != NULL)
	{
		char *nl = strchr(line, '\n');
		if (nl != NULL) *nl = '\0';

		if (line[0] == '#' || line[0] == '\0')
			continue;

		char *tab = strchr(line, '\t');
		if (tab == NULL)
			continue;
		*tab = '\0';

		/* Bound the account name to NICKLEN to avoid storing oversized
		 * strings from a corrupted or hand-edited db file.  Consumers
		 * that copy the account name into user->suser (size NICKLEN+1)
		 * would otherwise silently truncate; enforce the limit here. */
		char safe_account[NICKLEN + 1];
		op_strlcpy(safe_account, tab + 1, sizeof(safe_account));

		/* Avoid duplicate entries. */
		if (op_dictionary_retrieve(discord_account_cache, line) == NULL)
			op_dictionary_add(discord_account_cache,
					  op_strdup(line),
					  op_strdup(safe_account));
	}
	fclose(fp);
}

/* -------------------------------------------------------------------------
 * h_account_login hook — persist discord_uid → NickServ account mapping
 *
 * Fires when services sends SU <uid> <account> to mark a user as identified.
 * If the client is a Discord phantom (host == "discord.invalid"), we save
 * the discord_uid → account mapping so future sessions can pre-identify.
 * ---------------------------------------------------------------------- */

static void
hook_discord_account_login(void *vdata)
{
	hook_data_account_login *data = vdata;
	struct Client *client = data->source_p;

	if (client == NULL || EmptyString(data->account_name))
		return;

	/* Is this a Discord phantom?  Phantoms have "discord.invalid" as host. */
	if (strcmp(client->host, "discord.invalid") != 0)
		return;

	/* sockhost holds the Discord snowflake (set in find_or_create_phantom). */
	const char *discord_uid = client->sockhost;
	if (EmptyString(discord_uid) ||
	    strcmp(discord_uid, "discord.invalid") == 0)
		return;

	if (discord_account_cache == NULL)
		return;

	/* Update or insert the mapping.
	 * op_dictionary_delete frees only the element node, not the key or value;
	 * we must free both ourselves.  Retrieve the element first so we can free
	 * the stored key (op_strdup'd on a previous add) before discarding it. */
	op_dictionary_element *old_elem = op_dictionary_find(discord_account_cache, discord_uid);
	if (old_elem != NULL)
	{
		void *old_key  = (void *)old_elem->key;
		char *old_acct = old_elem->data;
		op_dictionary_delete(discord_account_cache, discord_uid);
		op_free(old_acct);
		op_free(old_key);
	}
	op_dictionary_add(discord_account_cache,
			  op_strdup(discord_uid),
			  op_strdup(data->account_name));

	ilog(L_MAIN, "discord: linked %s (Discord) → %s (NickServ)",
	     discord_uid, data->account_name);

	save_discord_accounts();
}

/* -------------------------------------------------------------------------
 * Public interface
 * ---------------------------------------------------------------------- */

void
discord_send_message(const char *channel_id, const char *nick,
		     const char *text)
{
	if (discord_helper == NULL)
		return;

	/* Bound nick and text to prevent oversized helper writes.
	 * channel_id is a Discord snowflake (18–20 digits) — safe as-is. */
	char safe_nick[NICKLEN + 1];
	char safe_text[BUFSIZE];
	op_strlcpy(safe_nick, nick,  sizeof(safe_nick));
	op_strlcpy(safe_text, text,  sizeof(safe_text));
	op_helper_write(discord_helper, "M %s %s :%s",
			channel_id, safe_nick, safe_text);
}

void
discord_send_typing(const char *channel_id)
{
	if (discord_helper == NULL)
		return;
	op_helper_write(discord_helper, "T %s", channel_id);
}

/*
 * discord_config_clear - free existing config and reset to defaults.
 * Called from newconf.c begin callbacks so each rehash starts clean.
 */
void
discord_config_clear(void)
{
	op_dlink_node *ptr, *next;

	op_free(discord_config.token);
	op_free(discord_config.guild_id);
	discord_config.token    = NULL;
	discord_config.guild_id = NULL;
	discord_config.enabled  = false;

	OP_DLINK_FOREACH_SAFE(ptr, next, discord_config.channel_maps.head)
	{
		op_free(ptr->data);
		op_dlinkDestroy(ptr, &discord_config.channel_maps);
	}
}

/*
 * init_discordproc - called from ircd startup (ircd/ircd.c).
 */
void
init_discordproc(void)
{
	phantom_by_nick = op_dictionary_create("discord nick->client",
					       op_dict_strcasecmp);
	phantom_by_uid  = op_dictionary_create("discord uid->client",
					       op_dict_strcasecmp);
	discord_to_irc  = op_dictionary_create("discord->irc channel map",
					       op_dict_strcasecmp);
	irc_to_discord  = op_dictionary_create("irc->discord channel map",
					       op_dict_strcasecmp);
	discord_account_cache = op_dictionary_create("discord account cache",
						     op_dict_strcasecmp);

	memset(&discord_config, 0, sizeof(discord_config));

	/* Load persisted discord_uid → NickServ account mappings. */
	load_discord_accounts();

	/* Register channel message hooks. */
	add_hook("privmsg_channel", hook_discord_privmsg);
	add_hook("tagmsg_channel",  hook_discord_tagmsg);
	add_hook("account_login",   hook_discord_account_login);

	ilog(L_MAIN, "Discord bridge subsystem initialised");
}

/*
 * start_discord_bridge - called after config is fully loaded.
 * If a discord{} block exists with a token and guild_id, start discordd.
 */
void
start_discord_bridge(void)
{
	if (!discord_config.enabled)
		return;
	if (EmptyString(discord_config.token) ||
	    EmptyString(discord_config.guild_id))
	{
		ilog(L_MAIN, "discord: bridge enabled but token/guild_id missing");
		return;
	}

	build_channel_maps();
	start_discordd();
}

/*
 * rehash_discord_bridge - called on REHASH after new config is loaded.
 *
 * Handles all four transitions:
 *   enabled → enabled:   resend token/channels; discordd reconnects if needed.
 *   disabled → disabled: nothing to do.
 *   enabled → disabled:  stop the helper and quit all phantoms.
 *   disabled → enabled:  start the helper as if this were initial startup.
 */
void
rehash_discord_bridge(void)
{
	if(!discord_config.enabled ||
	   EmptyString(discord_config.token) ||
	   EmptyString(discord_config.guild_id))
	{
		/* Bridge is now disabled or misconfigured.  Tear it down. */
		if(discord_helper != NULL)
		{
			discord_exit_all_phantoms();
			op_helper_close(discord_helper);
			discord_helper = NULL;
			ilog(L_MAIN, "discord: bridge stopped on rehash");
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Discord bridge stopped (disabled in config)");
		}
		return;
	}

	build_channel_maps();

	if(discord_helper == NULL)
	{
		/* Was disabled; now enabled — start fresh. */
		start_discordd();
	}
	else
	{
		/* Already running — push updated config (token, channels). */
		discord_configure();
	}
}
