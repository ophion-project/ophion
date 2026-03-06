/*
 * modules/m_ircx_listx.c
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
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
 * IRCX LISTX command
 *
 * LISTX [filter[,filter...]]
 *
 * Extended channel listing with property data.  Multiple filters may be
 * combined with commas (all must match).
 *
 * Filters:
 *   <N          - member count less than N
 *   >N          - member count greater than N
 *   #pattern    - channel name / glob pattern (e.g. #test*, #chat)
 *   C>N         - channel created more than N seconds ago
 *   C<N         - channel created less than N seconds ago
 *   T>N         - topic set more than N seconds ago
 *   T<N         - topic set less than N seconds ago
 *   TOPICONLY   - only channels that currently have a topic set
 *
 * Replies:
 *   811 - RPL_LISTXSTART
 *   812 - RPL_LISTXENTRY  channel modes membercount creationts topicts :topic
 *   813 - RPL_LISTXPICS   channel :pics-label  (if PICS property is set)
 *   816 - RPL_LISTXTRUNC  (if output is truncated)
 *   817 - RPL_LISTXEND
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "s_newconf.h"
#include "inline/stringops.h"
#include "op_radixtree.h"
#include "chmode.h"
#include "match.h"
#include "propertyset.h"

static const char ircx_listx_desc[] = "Provides IRCX LISTX command for extended channel listing";

static void m_listx(struct MsgBuf *msgbuf_p, struct Client *client_p,
		    struct Client *source_p, int parc, const char *parv[]);

struct Message listx_msgtab = {
	"LISTX", 0, 0, 0, 0,
	{mg_unreg, {m_listx, 0}, mg_ignore, mg_ignore, mg_ignore, {m_listx, 0}}
};

mapi_clist_av1 ircx_listx_clist[] = { &listx_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_listx, NULL, NULL, ircx_listx_clist, NULL, NULL, NULL, NULL, ircx_listx_desc);

static void
m_listx(struct MsgBuf *msgbuf_p, struct Client *client_p,
	struct Client *source_p, int parc, const char *parv[])
{
	int users_min = 0;
	int users_max = INT_MAX;
	/* C>N / C<N: creation time filters (in seconds from now) */
	long created_older_than = -1;	/* channel must be at least this many seconds old */
	long created_newer_than = -1;	/* channel must be at most this many seconds old */
	/* T>N / T<N: topic age filters (in seconds from now) */
	long topic_older_than = -1;	/* topic must have been set at least this many seconds ago */
	long topic_newer_than = -1;	/* topic must have been set at most this many seconds ago */
	int topiconly = 0;		/* if set, skip channels without a topic */
	int entry_count = 0;
	int max_entries = ConfigChannel.max_listx;
	char *chan_pattern = NULL;
	char filter_buf[CHANNELLEN + 1];
	time_t now = op_current_time();

	/* parse filters */
	if (parc > 1 && !EmptyString(parv[1]))
	{
		char *args = LOCAL_COPY(parv[1]);
		char *saveptr = NULL;

		for (char *tok = op_strtok_r(args, ",", &saveptr);
		     tok;
		     tok = op_strtok_r(NULL, ",", &saveptr))
		{
			if (*tok == '<' && IsDigit(*(tok + 1)))
			{
				/* <N: maximum member count */
				users_max = (int)strtol(tok + 1, NULL, 10);
				if (users_max > 0)
					users_max--;
			}
			else if (*tok == '>' && IsDigit(*(tok + 1)))
			{
				/* >N: minimum member count */
				users_min = (int)strtol(tok + 1, NULL, 10) + 1;
			}
			else if ((*tok == 'C' || *tok == 'c') &&
			         (*(tok + 1) == '>' || *(tok + 1) == '<') &&
			         IsDigit(*(tok + 2)))
			{
				/* C>N: channel created more than N seconds ago
				 * C<N: channel created less than N seconds ago */
				long secs = strtol(tok + 2, NULL, 10);
				if (*(tok + 1) == '>')
					created_older_than = secs;
				else
					created_newer_than = secs;
			}
			else if ((*tok == 'T' || *tok == 't') &&
			         (*(tok + 1) == '>' || *(tok + 1) == '<') &&
			         IsDigit(*(tok + 2)))
			{
				/* T>N: topic set more than N seconds ago
				 * T<N: topic set less than N seconds ago */
				long secs = strtol(tok + 2, NULL, 10);
				if (*(tok + 1) == '>')
					topic_older_than = secs;
				else
					topic_newer_than = secs;
			}
			else if (!op_strcasecmp(tok, "TOPICONLY"))
			{
				topiconly = 1;
			}
			else if (IsChanPrefix(*tok) || strchr(tok, '*') || strchr(tok, '?'))
			{
				/* channel name / glob pattern filter */
				op_strlcpy(filter_buf, tok, sizeof filter_buf);
				chan_pattern = filter_buf;
			}
		}
	}

	sendto_one(source_p, form_str(RPL_LISTXSTART), me.name, source_p->name);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, global_channel_list.head)
	{
		struct Channel *chptr = ptr->data;

		int visible = !SecretChannel(chptr) || IsMember(source_p, chptr);

		/* IRCX HIDDEN (+h): not listed via LISTX, but queryable by name */
		if (visible && chmode_flags['h'] && (chptr->mode.mode & chmode_flags['h'])
		    && !IsMember(source_p, chptr))
			visible = 0;

		if (!visible)
			continue;

		/* channel name pattern filter */
		if (chan_pattern && !match(chan_pattern, chptr->chname))
			continue;

		/* member count filters */
		if ((int)op_dlink_list_length(&chptr->members) < users_min ||
		    (int)op_dlink_list_length(&chptr->members) > users_max)
			continue;

		/* creation time filters */
		if (created_older_than >= 0)
		{
			/* channel must have been created at least this many seconds ago */
			if ((now - (time_t)chptr->channelts) < created_older_than)
				continue;
		}
		if (created_newer_than >= 0)
		{
			/* channel must have been created at most this many seconds ago */
			if ((now - (time_t)chptr->channelts) > created_newer_than)
				continue;
		}

		/* topic age filters */
		if (topiconly && (chptr->topic == NULL || !*chptr->topic))
			continue;

		if (topic_older_than >= 0 || topic_newer_than >= 0)
		{
			/* if a topic age filter is set and there is no topic, skip */
			if (chptr->topic == NULL || !*chptr->topic || chptr->topic_time == 0)
				continue;
			if (topic_older_than >= 0 &&
			    (now - (time_t)chptr->topic_time) < topic_older_than)
				continue;
			if (topic_newer_than >= 0 &&
			    (now - (time_t)chptr->topic_time) > topic_newer_than)
				continue;
		}

		char topic[TOPICLEN + 1];
		if (chptr->topic != NULL)
			op_strlcpy(topic, chptr->topic, sizeof topic);
		else
			topic[0] = '\0';
		strip_colour(topic);

		sendto_one(source_p, form_str(RPL_LISTXENTRY),
			   me.name, source_p->name,
			   chptr->chname,
			   channel_modes(chptr, source_p),
			   (unsigned long)op_dlink_list_length(&chptr->members),
			   (unsigned long)chptr->channelts,
			   (unsigned long)chptr->topic_time,
			   topic);

		{
			struct Property *pics_p = propertyset_find(&chptr->prop_list, "PICS");
			if (pics_p && pics_p->value)
				sendto_one(source_p, form_str(RPL_LISTXPICS),
					   me.name, source_p->name,
					   chptr->chname, pics_p->value);
		}

		if (++entry_count >= max_entries)
		{
			sendto_one(source_p, form_str(RPL_LISTXTRUNC),
				   me.name, source_p->name);
			break;
		}
	}

	sendto_one(source_p, form_str(RPL_LISTXEND), me.name, source_p->name);
}
