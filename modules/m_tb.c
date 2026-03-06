/* modules/m_tb.c
 *
 *  Copyright (C) 2003 Lee Hardy <lee@leeh.co.uk>
 *  Copyright (C) 2003-2005 ircd-ratbox development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 * 2.Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3.The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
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

#include "stdinc.h"
#include "send.h"
#include "channel.h"
#include "client.h"
#include "defaults.h"
#include "ircd.h"
#include "match.h"
#include "s_conf.h"
#include "msg.h"
#include "modules.h"
#include "hash.h"
#include "s_serv.h"

static const char tb_desc[] =
	"Provides TB and ETB commands for topic burst between servers";

static void ms_tb(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_etb(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message tb_msgtab = {
	"TB", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, mg_ignore, {ms_tb, 4}, mg_ignore, mg_ignore}
};
struct Message etb_msgtab = {
	"ETB", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, {ms_etb, 5}, {ms_etb, 5}, mg_ignore, mg_ignore}
};

mapi_clist_av1 tb_clist[] = { &tb_msgtab, &etb_msgtab, NULL };

DECLARE_MODULE_AV2(tb, NULL, NULL, tb_clist, NULL, NULL, NULL, NULL, tb_desc);

/*
 * ms_tb
 *      parv[1] = channel name
 *      parv[2] = topic timestamp
 *      parv[3] = topicwho (if parc == 5) or topic text
 *      parv[4] = topic text (if parc == 5)
 *
 * Processes an inbound topic burst.  Accepts the remote topic only when
 * the channel has no topic yet or the incoming timestamp is older than
 * the current one.  Suppresses the setter identity during a flattened-
 * links netburst.
 */
static void
ms_tb(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Channel *chptr;
	struct Client *display_p;
	const char *topic, *topicwho;
	time_t topicts;

	chptr = find_channel(parv[1]);
	if (chptr == NULL)
		return;

	topicts = atol(parv[2]);

	display_p = (ConfigServerHide.flatten_links && !HasSentEob(source_p))
		? &me : source_p;

	if (parc == 5)
	{
		topicwho = parv[3];
		topic    = parv[4];
	}
	else
	{
		topicwho = display_p->name;
		topic    = parv[3];
	}

	if (EmptyString(topic))
		return;

	if (chptr->topic == NULL || chptr->topic_time > topicts)
	{
		if (chptr->topic != NULL && strcmp(chptr->topic, topic) == 0)
			return;

		set_channel_topic(chptr, topic, topicwho, topicts);
		sendto_channel_local(display_p, ALL_MEMBERS, chptr,
			":%s TOPIC %s :%s",
			display_p->name, chptr->chname, topic);
		sendto_server(client_p, chptr, CAP_TB | CAP_TS6, NOCAPS,
			":%s TB %s %ld %s%s:%s",
			use_id(source_p), chptr->chname, (long)chptr->topic_time,
			ConfigChannel.burst_topicwho ? chptr->topic_info : "",
			ConfigChannel.burst_topicwho ? " " : "",
			chptr->topic);
	}
}

/*
 * ms_etb
 *      parv[1] = channel timestamp
 *      parv[2] = channel name
 *      parv[3] = topic timestamp
 *      parv[4] = topicwho
 *      parv[5] = topic text
 *
 * Extended topic burst handler.  Accepts the topic when the incoming
 * channel timestamp is older, or equal with a newer topic timestamp.
 * Propagates via ETB to EOPMOD-capable servers and falls back to TB
 * or a SJOIN+TOPIC+PART sequence for older servers.
 */
static void
ms_etb(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Channel *chptr;
	struct Client *display_p, *source_server_p;
	const char *topic, *topicwho;
	time_t channelts, topicts;
	int textchange, can_use_tb, member;

	channelts = atol(parv[1]);
	chptr = find_channel(parv[2]);
	if (chptr == NULL)
		return;

	topicts = atol(parv[3]);

	display_p = (IsServer(source_p) && ConfigServerHide.flatten_links &&
			!HasSentEob(source_p))
		? &me : source_p;

	topicwho = parv[4];
	topic    = parv[parc - 1];

	if (chptr->topic == NULL || chptr->channelts > channelts ||
		(chptr->channelts == channelts && chptr->topic_time < topicts))
	{
		textchange  = (chptr->topic == NULL || strcmp(chptr->topic, topic));
		can_use_tb  = textchange && !EmptyString(topic) &&
			(chptr->topic == NULL || chptr->topic_time > topicts);

		set_channel_topic(chptr, topic, topicwho, topicts);
		topic    = chptr->topic    ? chptr->topic    : "";
		topicwho = chptr->topic_info ? chptr->topic_info : topicwho;

		if (textchange)
		{
			if (IsPerson(display_p))
				sendto_channel_local(display_p, ALL_MEMBERS, chptr,
					":%s!%s@%s TOPIC %s :%s",
					display_p->name, display_p->username,
					display_p->host, chptr->chname, topic);
			else
				sendto_channel_local(display_p, ALL_MEMBERS, chptr,
					":%s TOPIC %s :%s",
					display_p->name, chptr->chname, topic);
		}

		sendto_server(client_p, chptr, CAP_EOPMOD | CAP_TS6, NOCAPS,
			":%s ETB %ld %s %ld %s :%s",
			use_id(source_p), (long)channelts, chptr->chname,
			(long)topicts, topicwho, topic);

		source_server_p = IsServer(source_p) ? source_p : source_p->servptr;

		if (can_use_tb)
		{
			sendto_server(client_p, chptr, CAP_TB | CAP_TS6, CAP_EOPMOD,
				":%s TB %s %ld %s :%s",
				use_id(source_server_p), chptr->chname,
				(long)topicts, topicwho, topic);
		}
		else if (IsPerson(source_p) && textchange)
		{
			member = IsMember(source_p, chptr);
			if (!member)
				sendto_server(client_p, chptr, CAP_TS6, CAP_EOPMOD,
					":%s SJOIN %ld %s + :@%s",
					use_id(source_server_p),
					(long)chptr->channelts,
					chptr->chname, use_id(source_p));

			if (EmptyString(topic) || topicts >= op_current_time() - 60)
			{
				sendto_server(client_p, chptr, CAP_TS6, CAP_EOPMOD,
					":%s TOPIC %s :%s",
					use_id(source_p), chptr->chname, topic);
			}
			else
			{
				sendto_server(client_p, chptr, CAP_TS6, CAP_EOPMOD,
					":%s TOPIC %s :%s",
					use_id(source_p), chptr->chname, "");
				sendto_server(client_p, chptr, CAP_TB | CAP_TS6, CAP_EOPMOD,
					":%s TB %s %ld %s :%s",
					use_id(source_server_p), chptr->chname,
					(long)topicts, topicwho, topic);
			}

			if (!member)
				sendto_server(client_p, chptr, CAP_TS6, CAP_EOPMOD,
					":%s PART %s :Topic set for %s",
					use_id(source_p), chptr->chname, topicwho);
		}
		else if (textchange)
		{
			sendto_server(client_p, chptr, CAP_TS6, CAP_EOPMOD,
				":%s NOTICE %s :*** Notice -- Dropping topic change for %s",
				me.id, chptr->chname, chptr->chname);
		}
	}
}
