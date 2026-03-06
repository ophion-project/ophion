/*
 * ophion: an advanced internet relay chat daemon.
 * discordproc.h: Discord bridge helper process interface.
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

#ifndef INCLUDED_discordproc_h
#define INCLUDED_discordproc_h

/*
 * Wire protocol — ircd <-> discordd (line-based, newline terminated)
 *
 * ircd -> discordd:
 *   C <token> <guild_id>              Configure (sent on start and rehash)
 *   B <channel_id> <irc_channel>      Register a channel mapping
 *   M <channel_id> <nick> :<text>     Relay IRC message to a Discord channel
 *   T <channel_id>                    Relay typing indicator
 *
 * discordd -> ircd:
 *   G <guild_name>                    Gateway READY; guild_name is %-encoded
 *   P <channel_id> <user_id> <nick> <msgid> :<text>
 *                                     Discord message received
 *   Y <channel_id> <user_id> <nick>   Typing start
 *   D <channel_id> <msgid>            Message deleted
 *   E <channel_id> <msgid> <user_id> <nick> :<text>
 *                                     Message edited
 *   W <level> :<message>              Log/warning (level: D I W C)
 *
 * Field notes:
 *   <nick>        Discord username sanitised for IRC (spaces->_, non-ASCII
 *                 stripped, truncated to 30 chars)
 *   <msgid>       Discord message snowflake (64-bit decimal string)
 *   <channel_id>  Discord channel snowflake
 *   <user_id>     Discord user snowflake
 *   <%text>       %-encoded so spaces/newlines are safe in the field
 */

/* Maximum length of a Discord snowflake string (64-bit decimal) */
#define DISCORD_SNOWFLAKE_LEN   21
/* Maximum nick length we impose on Discord usernames bridged to IRC */
#define DISCORD_NICK_LEN        30

/* A mapping between one IRC channel and one Discord channel. */
struct DiscordChannelMap
{
	char irc_channel[CHANNELLEN + 1];
	char discord_channel_id[DISCORD_SNOWFLAKE_LEN];
};

/* Runtime configuration for the Discord bridge. */
struct DiscordConfig
{
	char   *token;            /* "Bot xxxx..." */
	char   *guild_id;         /* Discord guild snowflake */
	op_dlink_list channel_maps; /* list of struct DiscordChannelMap */
	bool    enabled;
};

extern struct DiscordConfig discord_config;
extern op_helper *discord_helper;

/* discordproc.c public interface */
void init_discordproc(void);
void start_discord_bridge(void);
void rehash_discord_bridge(void);
void discord_send_message(const char *channel_id, const char *nick,
			  const char *text);
void discord_send_typing(const char *channel_id);

/* Called from newconf.c config callbacks */
void discord_config_clear(void);

#endif /* INCLUDED_discordproc_h */
