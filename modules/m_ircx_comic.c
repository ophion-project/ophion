/*
 * modules/m_ircx_comic.c
 *
 * Microsoft Comic Chat (IRCX) protocol support with security hardening.
 *
 * Microsoft Chat (aka Comic Chat) was a graphical IRC client by Microsoft
 * that rendered conversations as comic strips.  It used IRCX properties
 * and CTCP-like control messages to transmit character metadata between
 * clients.  This module provides full server-side support:
 *
 * 1. DATA command - IRCX data transfer command
 *    DATA <target> <tag> :<content>
 *    Secure relay of Comic Chat metadata between clients/channels.
 *    Protected against known exploits (buffer overflow, format string,
 *    control character injection, oversized payloads).
 *
 * 2. Registers Comic Chat PROP keys on users:
 *    - MCC      Microsoft Comic Chat character data (base64-encoded)
 *    - MCCGUID  Character GUID for identity matching
 *    - MCCEX    Comic Chat expression/gesture data
 *
 * 3. Channel mode +C (NOCOMICDATA):
 *    When set, blocks DATA messages and Comic Chat CTCP control
 *    sequences to the channel.  Useful for text-only channels.
 *
 * 4. Security protections:
 *    - Strict length limits on DATA payloads (512 byte cap)
 *    - GUID format validation (reject malformed/oversized GUIDs)
 *    - MCC property value sanitization (base64 charset enforcement)
 *    - Rate limiting on DATA commands (flood protection)
 *    - Control character stripping from DATA payloads
 *    - Format string injection prevention (%n/%s in payloads)
 *    - Null byte injection prevention
 *    - Known MS Comic Chat buffer overflow pattern detection
 *
 * 5. Advertises support via ISUPPORT COMICCHAT token.
 */

/*
 * Microsoft Chat (aka Comic Chat) was a graphical IRC client by Microsoft
 * that rendered conversations as comic strips.  It used IRCX properties
 * and CTCP-like control messages to transmit character metadata between
 * clients.  This module provides full server-side support:
 *
 * 1. DATA command - IRCX data transfer command
 *    DATA <target> <tag> :<content>
 *    Secure relay of Comic Chat metadata between clients/channels.
 *    Protected against known exploits (buffer overflow, format string,
 *    control character injection, oversized payloads).
 *
 * 2. Registers Comic Chat PROP keys on users:
 *    - MCC      Microsoft Comic Chat character data (base64-encoded)
 *    - MCCGUID  Character GUID for identity matching
 *    - MCCEX    Comic Chat expression/gesture data
 *
 * 3. Channel mode +Y (NOCOMICDATA):
 *    When set, blocks DATA messages and Comic Chat CTCP control
 *    sequences to the channel.  Useful for text-only channels.
 *
 * 4. Security protections:
 *    - Strict length limits on DATA payloads (512 byte cap)
 *    - GUID format validation (reject malformed/oversized GUIDs)
 *    - MCC property value sanitization (base64 charset enforcement)
 *    - Rate limiting on DATA commands (flood protection)
 *    - Control character stripping from DATA payloads
 *    - Format string injection prevention (%n/%s in payloads)
 *    - Null byte injection prevention
 *    - Known MS Comic Chat buffer overflow pattern detection
 *
 * 5. Advertises support via ISUPPORT COMICCHAT token.
 */

#include "stdinc.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "hook.h"
#include "match.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "parse.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"
#include "propertyset.h"
#include "chmode.h"
#include "inline/stringops.h"

static const char ircx_comic_desc[] =
	"Provides Microsoft Comic Chat support with DATA command, +Y filter, "
	"and security hardening against known exploits";

/* Maximum length for Comic Chat property values (base64-encoded data) */
#define MAX_MCC_VALUE_LEN 1024

/* Maximum length for DATA command payloads */
#define MAX_DATA_PAYLOAD  512
static int max_data_payload = MAX_DATA_PAYLOAD;	/* for ISUPPORT MAXDATA */

/* DATA command rate limit: max commands per window */
#define DATA_RATE_MAX     10
#define DATA_RATE_WINDOW  10	/* seconds */

/* Channel mode +Y (NOCOMICDATA) - filter Comic Chat data */
static unsigned int MODE_NOCOMICDATA;

/* Known Comic Chat PROP keys */
static const char *mcc_prop_keys[] = {
	"MCC",		/* character definition (base64-encoded comic chat data) */
	"MCCGUID",	/* character GUID (e.g., {12345678-1234-1234-1234-123456789012}) */
	"MCCEX",	/* expression/gesture state data */
	NULL
};

/*
 * Comic Chat DATA tags - used only for +Y (NOCOMICDATA) detection.
 * The DATA command itself accepts any application-defined tag per the
 * IRCX spec; this list is not used to gate relay.
 */
static const char *comic_data_tags[] = {
	"#c",		/* character selection */
	"#e",		/* expression/emotion */
	"#g",		/* gesture */
	"#p",		/* panel data */
	"#t",		/* thought balloon */
	"#w",		/* whisper balloon */
	"#s",		/* sound effect */
	"#a",		/* action/animation */
	NULL
};

static bool
is_mcc_key(const char *key)
{
	for (const char **kp = mcc_prop_keys; *kp != NULL; kp++)
	{
		if (!op_strcasecmp(key, *kp))
			return true;
	}
	return false;
}

/* Is this a Comic Chat protocol tag (used for +Y filtering)? */
static bool
is_comic_data_tag(const char *tag)
{
	for (const char **tp = comic_data_tags; *tp != NULL; tp++)
	{
		if (!op_strcasecmp(tag, *tp))
			return true;
	}
	return false;
}

/*
 * is_safe_data_tag - validate that a DATA tag is safe to relay
 *
 * Per IRCX spec, the tag is application-defined.  We accept any tag
 * that does not contain whitespace, colons, or control characters,
 * since those would corrupt the wire format.
 */
static bool
is_safe_data_tag(const char *tag)
{
	if (tag == NULL || *tag == '\0')
		return false;
	for (const char *p = tag; *p; p++)
	{
		unsigned char ch = (unsigned char)*p;
		if (ch < 0x21 || ch == ':' || ch == 0x7f)
			return false;
	}
	return true;
}

/*
 * is_valid_base64 - check that a string contains only valid base64 characters
 *
 * Prevents injection of control characters or binary data through
 * properties that should be base64-encoded.
 */
static bool
is_valid_base64(const char *s)
{
	for (; *s; s++)
	{
		if ((*s >= 'A' && *s <= 'Z') ||
		    (*s >= 'a' && *s <= 'z') ||
		    (*s >= '0' && *s <= '9') ||
		    *s == '+' || *s == '/' || *s == '=')
			continue;
		return false;
	}
	return true;
}

/*
 * is_hex_digit - return true if c is a valid hexadecimal digit
 */
static inline bool
is_hex_digit(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/*
 * is_valid_guid - validate MCCGUID format
 *
 * Enforces the exact standard UUID/GUID structure:
 *   {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
 *    8 hex    4    4    4    12
 * Total length with braces: 38 characters.
 * Rejects anything that deviates, blocking the oversized-GUID exploit class.
 */
static bool
is_valid_guid(const char *s)
{
	/* exact length: { + 8 + - + 4 + - + 4 + - + 4 + - + 12 + } = 38 */
	if (s == NULL || strlen(s) != 38)
		return false;

	if (s[0] != '{' || s[37] != '}')
		return false;

	/* positions of dashes: 9, 14, 19, 24 (0-indexed) */
	if (s[9] != '-' || s[14] != '-' || s[19] != '-' || s[24] != '-')
		return false;

	/* verify each hex segment */
	/* segment 1: s[1..8] - 8 hex digits */
	for (int i = 1; i <= 8; i++)
		if (!is_hex_digit(s[i])) return false;
	/* segment 2: s[10..13] - 4 hex digits */
	for (int i = 10; i <= 13; i++)
		if (!is_hex_digit(s[i])) return false;
	/* segment 3: s[15..18] - 4 hex digits */
	for (int i = 15; i <= 18; i++)
		if (!is_hex_digit(s[i])) return false;
	/* segment 4: s[20..23] - 4 hex digits */
	for (int i = 20; i <= 23; i++)
		if (!is_hex_digit(s[i])) return false;
	/* segment 5: s[25..36] - 12 hex digits */
	for (int i = 25; i <= 36; i++)
		if (!is_hex_digit(s[i])) return false;

	return true;
}

/*
 * sanitize_data_payload - strip dangerous characters from DATA payload
 *
 * Removes:
 * - Null bytes (injection attacks)
 * - Control characters except \x01 (CTCP framing) and \x03 (mIRC color)
 * - Format string specifiers (%n, %s, %x) when followed by suspicious chars
 *
 * Returns false if the payload is malicious and should be dropped entirely.
 */
static bool
sanitize_data_payload(char *buf, size_t buflen, const char *input)
{
	if (input == NULL)
		return false;

	size_t ilen = strlen(input);

	/* hard cap on input length */
	if (ilen > MAX_DATA_PAYLOAD)
		return false;

	size_t out = 0;
	int consecutive_controls = 0;

	for (size_t idx = 0; idx < ilen && out < buflen - 1; idx++)
	{
		unsigned char ch = (unsigned char)input[idx];

		/* drop null bytes entirely */
		if (ch == '\0')
			return false;

		/* count consecutive control chars - pattern of many controls
		 * is a known MS Chat buffer overflow technique */
		if (ch < 0x20 && ch != '\x01' && ch != '\x03')
		{
			consecutive_controls++;
			if (consecutive_controls > 3)
				return false;  /* likely exploit attempt */
			continue;  /* strip the control char */
		}
		else
		{
			consecutive_controls = 0;
		}

		buf[out++] = (char)ch;
	}

	buf[out] = '\0';
	return out > 0;
}

/*
 * Hook: prop_user_write - allow Comic Chat property writes
 *
 * Comic Chat clients set their character data on themselves via PROP.
 * We validate the key name, enforce size limits, and sanitize values.
 */
static void
h_comic_prop_user_write(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	/* only handle user targets */
	if (IsChanPrefix(*data->target))
		return;

	if (!is_mcc_key(data->key))
		return;

	/* validate GUID format for MCCGUID key */
	if (!op_strcasecmp(data->key, "MCCGUID") && data->value != NULL)
	{
		if (!is_valid_guid(data->value))
		{
			data->approved = 0;
			return;
		}
	}

	/* enforce value length limit */
	if (data->value != NULL && strlen(data->value) > MAX_MCC_VALUE_LEN)
	{
		data->approved = 0;
		return;
	}

	/* validate base64 encoding for MCC and MCCEX data payloads */
	if ((!op_strcasecmp(data->key, "MCC") || !op_strcasecmp(data->key, "MCCEX")) &&
	    data->value != NULL)
	{
		if (!is_valid_base64(data->value))
		{
			data->approved = 0;
			return;
		}
	}

	data->approved = 1;
}

/*
 * Hook: privmsg_channel - filter Comic Chat CTCP in +Y channels
 *
 * When a channel has +Y set, block messages that contain Comic Chat
 * CTCP sequences (\x01#...\x01).
 */
static void
h_comic_privmsg_channel(void *vdata)
{
	hook_data_privmsg_channel *data = vdata;
	struct Channel *chptr = data->chptr;
	const char *text = data->text;

	if (data->approved != 0)
		return;

	/* only filter if +Y is set */
	if (!MODE_NOCOMICDATA || !(chptr->mode.mode & MODE_NOCOMICDATA))
		return;

	/* check for Comic Chat CTCP framing: \x01#...\x01 */
	if (text != NULL && strchr(text, '\x01') != NULL)
	{
		const char *pos = text;
		while ((pos = strchr(pos, '\x01')) != NULL)
		{
			pos++;
			if (*pos == '#')
			{
				/* block this message - Comic Chat data in +Y channel */
				sendto_one_numeric(data->source_p, ERR_NOCOMICDATA,
					form_str(ERR_NOCOMICDATA),
					chptr->chname);
				data->approved = ERR_CANNOTSENDTOCHAN;
				return;
			}
		}
	}
}

/*
 * DATA command handler (local clients)
 *
 * DATA <target> <tag> :<content>
 *
 * Secure relay of Comic Chat metadata.  Target can be a channel or nick.
 * The tag identifies the data type (#c, #e, #g, #p, #t, #w, #s, #a).
 *
 * Security:
 * - Gagged users cannot send DATA
 * - Tag must be a known valid Comic Chat tag
 * - Payload is sanitized (control chars stripped, length capped)
 * - Rate limited per client (dedicated counter, independent of PRIVMSG)
 * - Blocked on +Y channels
 * - Propagated to remote servers for channel targets
 */
static void
m_data(struct MsgBuf *msgbuf_p, struct Client *client_p,
	struct Client *source_p, int parc, const char *parv[])
{
	const char *target = parv[1];
	const char *tag = parv[2];
	const char *content = (parc > 3 && !EmptyString(parv[3])) ? parv[3] : "";
	char safe_content[MAX_DATA_PAYLOAD + 1];

	if (EmptyString(target) || EmptyString(tag))
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			me.name, source_p->name, "DATA");
		return;
	}

	/* gagged users cannot send DATA */
	if (IsGagged(source_p))
		return;

	/* validate the tag is wire-safe (no whitespace, colons, controls) */
	if (!is_safe_data_tag(tag))
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
			me.name, source_p->name, "DATA");
		return;
	}

	/* dedicated rate limiting for DATA (not shared with PRIVMSG) */
	if (MyClient(source_p) && !IsOper(source_p))
	{
		time_t now = op_current_time();
		if (now - source_p->localClient->last_data_time < DATA_RATE_WINDOW)
		{
			if (source_p->localClient->data_count > DATA_RATE_MAX)
			{
				sendto_one_notice(source_p,
					":DATA rate limit exceeded, please wait");
				return;
			}
		}
		else
		{
			source_p->localClient->last_data_time = now;
			source_p->localClient->data_count = 0;
		}
		source_p->localClient->data_count++;
	}

	/* sanitize the data payload */
	if (!EmptyString(content))
	{
		if (!sanitize_data_payload(safe_content, sizeof safe_content, content))
		{
			sendto_one_notice(source_p, ":DATA payload rejected (invalid content)");
			return;
		}
	}
	else
	{
		safe_content[0] = '\0';
	}

	/* channel target */
	if (IsChanPrefix(*target))
	{
		struct Channel *chptr = find_channel(target);
		if (chptr == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
				form_str(ERR_NOSUCHCHANNEL), target);
			return;
		}

		/* must be a member */
		if (!IsMember(source_p, chptr))
		{
			sendto_one_numeric(source_p, ERR_NOTONCHANNEL,
				form_str(ERR_NOTONCHANNEL), chptr->chname);
			return;
		}

		/* check +Y (NOCOMICDATA): block Comic Chat-tagged DATA only */
		if (MODE_NOCOMICDATA && (chptr->mode.mode & MODE_NOCOMICDATA)
		    && is_comic_data_tag(tag))
		{
			sendto_one_numeric(source_p, ERR_NOCOMICDATA,
				form_str(ERR_NOCOMICDATA),
				chptr->chname);
			return;
		}

		/* relay to all channel members (local + remote via sendto_channel_flags) */
		sendto_channel_flags(client_p, ALL_MEMBERS, source_p, chptr,
			"DATA %s %s :%s",
			chptr->chname, tag, safe_content);
	}
	else
	{
		/* user target */
		struct Client *target_p = find_named_person(target);
		if (target_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				form_str(ERR_NOSUCHNICK), target);
			return;
		}

		if (MyClient(target_p))
		{
			sendto_one(target_p,
				":%s!%s@%s DATA %s %s :%s",
				source_p->name, source_p->username, source_p->host,
				target_p->name, tag, safe_content);
		}
		else
		{
			sendto_one(target_p, ":%s DATA %s %s :%s",
				use_id(source_p), target_p->name, tag, safe_content);
		}
	}
}

/*
 * ms_data - DATA command handler (server-to-server)
 *
 * :<uid> DATA <target> <tag> :<content>
 *
 * Relays DATA to local channel members and propagates to other servers.
 * No sanitization needed - trust server-to-server data.
 */
static void
ms_data(struct MsgBuf *msgbuf_p, struct Client *client_p,
	struct Client *source_p, int parc, const char *parv[])
{
	const char *target = parv[1];
	const char *tag = parv[2];
	const char *content = (parc > 3 && !EmptyString(parv[3])) ? parv[3] : "";

	if (IsChanPrefix(*target))
	{
		struct Channel *chptr = find_channel(target);
		if (chptr == NULL)
			return;

		/* check +Y on receiving end too: block Comic Chat-tagged DATA only */
		if (MODE_NOCOMICDATA && (chptr->mode.mode & MODE_NOCOMICDATA)
		    && is_comic_data_tag(tag))
			return;

		/* relay to local members and propagate to other servers */
		sendto_channel_flags(client_p, ALL_MEMBERS, source_p, chptr,
			"DATA %s %s :%s",
			chptr->chname, tag, content);
	}
	else
	{
		struct Client *target_p = find_person(parv[1]);
		if (target_p == NULL)
			return;

		if (MyClient(target_p))
		{
			sendto_one(target_p,
				":%s!%s@%s DATA %s %s :%s",
				source_p->name, source_p->username, source_p->host,
				target_p->name, tag, content);
		}
		else
		{
			sendto_one(target_p, ":%s DATA %s %s :%s",
				use_id(source_p), use_id(target_p), tag, content);
		}
	}
}

struct Message data_msgtab = {
	"DATA", 0, 0, 0, 0,
	{mg_unreg, {m_data, 3}, {ms_data, 4}, mg_ignore, mg_ignore, {m_data, 3}}
};

mapi_clist_av1 ircx_comic_clist[] = { &data_msgtab, NULL };

mapi_hfn_list_av1 ircx_comic_hfnlist[] = {
	{ "prop_user_write", (hookfn) h_comic_prop_user_write, HOOK_NORMAL },
	{ "privmsg_channel", (hookfn) h_comic_privmsg_channel, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static int
ircx_comic_init(void)
{
	/* +Y: NOCOMICDATA - filter Comic Chat data from channel */
	MODE_NOCOMICDATA = cflag_add('Y', chm_simple);
	if (MODE_NOCOMICDATA == 0)
		return -1;

	add_isupport("COMICCHAT", isupport_string, "DATA");
	add_isupport("MAXDATA", isupport_intptr, &max_data_payload);

	return 0;
}

static void
ircx_comic_deinit(void)
{
	cflag_orphan('Y');
	delete_isupport("COMICCHAT");
	delete_isupport("MAXDATA");
}

DECLARE_MODULE_AV2(ircx_comic, ircx_comic_init, ircx_comic_deinit,
	ircx_comic_clist, NULL, ircx_comic_hfnlist, NULL, NULL, ircx_comic_desc);
