/* modules/m_monitor.c
 *
 *  Copyright (C) 2005 Lee Hardy <lee@leeh.co.uk>
 *  Copyright (C) 2005 ircd-ratbox development team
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
#include "client.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "monitor.h"
#include "numeric.h"
#include "s_conf.h"
#include "send.h"
#include "supported.h"

static const char monitor_desc[] =
	"Provides the MONITOR facility for tracking user signon and signoff";

static int monitor_init(void);
static void monitor_deinit(void);
static void m_monitor(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message monitor_msgtab = {
	"MONITOR", 0, 0, 0, 0,
	{mg_unreg, {m_monitor, 2}, mg_ignore, mg_ignore, mg_ignore, {m_monitor, 2}}
};

mapi_clist_av1 monitor_clist[] = { &monitor_msgtab, NULL };

DECLARE_MODULE_AV2(monitor, monitor_init, monitor_deinit, monitor_clist,
	NULL, NULL, NULL, NULL, monitor_desc);

static int
monitor_init(void)
{
	add_isupport("MONITOR", isupport_intptr, &ConfigFileEntry.max_monitor);
	return 0;
}

static void
monitor_deinit(void)
{
	delete_isupport("MONITOR");
}

/*
 * add_monitor - subscribe a client to a comma-separated list of nicks.
 * Sends RPL_MONONLINE/RPL_MONOFFLINE for each nick's current status.
 */
static void
add_monitor(struct Client *client_p, const char *nicks)
{
	char onbuf[BUFSIZE], offbuf[BUFSIZE];
	char *onptr, *offptr;
	int mlen, cur_onlen, cur_offlen, arglen;
	const char *name;
	char *tmp, *p;

	cur_offlen = cur_onlen = mlen = snprintf(onbuf, sizeof(onbuf),
		form_str(RPL_MONONLINE), me.name, client_p->name, "");
	snprintf(offbuf, sizeof(offbuf),
		form_str(RPL_MONOFFLINE), me.name, client_p->name, "");

	onptr = onbuf + mlen;
	offptr = offbuf + mlen;
	tmp = LOCAL_COPY(nicks);

	for (name = op_strtok_r(tmp, ",", &p); name;
	     name = op_strtok_r(NULL, ",", &p))
	{
		struct Client *target_p;
		struct monitor *monptr;

		if (EmptyString(name) || strlen(name) > NICKLEN - 1)
			continue;

		if (op_dlink_list_length(&client_p->localClient->monitor_list) >=
		    (unsigned long)ConfigFileEntry.max_monitor)
		{
			char overflow[100];

			if (cur_onlen != mlen)
				sendto_one(client_p, "%s", onbuf);
			if (cur_offlen != mlen)
				sendto_one(client_p, "%s", offbuf);

			if (p)
				snprintf(overflow, sizeof(overflow), "%s,%s", name, p);
			else
				snprintf(overflow, sizeof(overflow), "%s", name);

			sendto_one(client_p, form_str(ERR_MONLISTFULL),
				me.name, client_p->name,
				ConfigFileEntry.max_monitor, overflow);
			return;
		}

		if (!clean_nick(name, 0, 1))
			continue;

		monptr = find_monitor(name, 1);

		if (op_dlinkFind(client_p, &monptr->users))
			continue;

		op_dlinkAddAlloc(client_p, &monptr->users);
		op_dlinkAddAlloc(monptr, &client_p->localClient->monitor_list);

		target_p = find_named_person(name);
		if (target_p != NULL)
		{
			if (cur_onlen + (int)strlen(target_p->name) +
			    (int)strlen(target_p->username) +
			    (int)strlen(target_p->host) + 3 >= BUFSIZE - 3)
			{
				sendto_one(client_p, "%s", onbuf);
				cur_onlen = mlen;
				onptr = onbuf + mlen;
			}

			if (cur_onlen != mlen)
			{
				*onptr++ = ',';
				cur_onlen++;
			}

			arglen = snprintf(onptr,
				(size_t)(onbuf + sizeof(onbuf) - onptr),
				"%s!%s@%s",
				target_p->name, target_p->username, target_p->host);
			onptr += arglen;
			cur_onlen += arglen;
		}
		else
		{
			if (cur_offlen + (int)strlen(name) + 1 >= BUFSIZE - 3)
			{
				sendto_one(client_p, "%s", offbuf);
				cur_offlen = mlen;
				offptr = offbuf + mlen;
			}

			if (cur_offlen != mlen)
			{
				*offptr++ = ',';
				cur_offlen++;
			}

			arglen = (int)op_strlcpy(offptr, name,
				(size_t)(offbuf + sizeof(offbuf) - offptr));
			offptr += arglen;
			cur_offlen += arglen;
		}
	}

	if (cur_onlen != mlen)
		sendto_one(client_p, "%s", onbuf);
	if (cur_offlen != mlen)
		sendto_one(client_p, "%s", offbuf);
}

static void
del_monitor(struct Client *client_p, const char *nicks)
{
	struct monitor *monptr;
	const char *name;
	char *tmp, *p;

	if (!op_dlink_list_length(&client_p->localClient->monitor_list))
		return;

	tmp = LOCAL_COPY(nicks);

	for (name = op_strtok_r(tmp, ",", &p); name;
	     name = op_strtok_r(NULL, ",", &p))
	{
		if (EmptyString(name))
			continue;

		monptr = find_monitor(name, 0);
		if (monptr == NULL)
			continue;

		op_dlinkFindDestroy(client_p, &monptr->users);
		op_dlinkFindDestroy(monptr, &client_p->localClient->monitor_list);
		free_monitor(monptr);
	}
}

static void
list_monitor(struct Client *client_p)
{
	char buf[BUFSIZE];
	char *nbuf;
	int mlen, cur_len, arglen;
	op_dlink_node *ptr;

	if (!op_dlink_list_length(&client_p->localClient->monitor_list))
	{
		sendto_one(client_p, form_str(RPL_ENDOFMONLIST),
			me.name, client_p->name);
		return;
	}

	cur_len = mlen = snprintf(buf, sizeof(buf),
		form_str(RPL_MONLIST), me.name, client_p->name, "");
	nbuf = buf + mlen;

	OP_DLINK_FOREACH(ptr, client_p->localClient->monitor_list.head)
	{
		struct monitor *monptr = ptr->data;

		if (cur_len + (int)strlen(monptr->name) + 1 >= BUFSIZE - 3)
		{
			sendto_one(client_p, "%s", buf);
			nbuf = buf + mlen;
			cur_len = mlen;
		}

		if (cur_len != mlen)
		{
			*nbuf++ = ',';
			cur_len++;
		}

		arglen = (int)op_strlcpy(nbuf, monptr->name,
			(size_t)(buf + sizeof(buf) - nbuf));
		cur_len += arglen;
		nbuf += arglen;
	}

	sendto_one(client_p, "%s", buf);
	sendto_one(client_p, form_str(RPL_ENDOFMONLIST),
		me.name, client_p->name);
}

static void
show_monitor_status(struct Client *client_p)
{
	char onbuf[BUFSIZE], offbuf[BUFSIZE];
	char *onptr, *offptr;
	int mlen, cur_onlen, cur_offlen, arglen;
	op_dlink_node *ptr;

	mlen = cur_onlen = snprintf(onbuf, sizeof(onbuf),
		form_str(RPL_MONONLINE), me.name, client_p->name, "");
	cur_offlen = snprintf(offbuf, sizeof(offbuf),
		form_str(RPL_MONOFFLINE), me.name, client_p->name, "");

	onptr = onbuf + mlen;
	offptr = offbuf + mlen;

	OP_DLINK_FOREACH(ptr, client_p->localClient->monitor_list.head)
	{
		struct monitor *monptr = ptr->data;
		struct Client *target_p = find_named_person(monptr->name);

		if (target_p != NULL)
		{
			if (cur_onlen + (int)strlen(target_p->name) +
			    (int)strlen(target_p->username) +
			    (int)strlen(target_p->host) + 3 >= BUFSIZE - 3)
			{
				sendto_one(client_p, "%s", onbuf);
				cur_onlen = mlen;
				onptr = onbuf + mlen;
			}

			if (cur_onlen != mlen)
			{
				*onptr++ = ',';
				cur_onlen++;
			}

			arglen = snprintf(onptr,
				(size_t)(onbuf + sizeof(onbuf) - onptr),
				"%s!%s@%s",
				target_p->name, target_p->username, target_p->host);
			onptr += arglen;
			cur_onlen += arglen;
		}
		else
		{
			if (cur_offlen + (int)strlen(monptr->name) + 1 >= BUFSIZE - 3)
			{
				sendto_one(client_p, "%s", offbuf);
				cur_offlen = mlen;
				offptr = offbuf + mlen;
			}

			if (cur_offlen != mlen)
			{
				*offptr++ = ',';
				cur_offlen++;
			}

			arglen = (int)op_strlcpy(offptr, monptr->name,
				(size_t)(offbuf + sizeof(offbuf) - offptr));
			offptr += arglen;
			cur_offlen += arglen;
		}
	}

	if (cur_onlen != mlen)
		sendto_one(client_p, "%s", onbuf);
	if (cur_offlen != mlen)
		sendto_one(client_p, "%s", offbuf);
}

/*
 * m_monitor
 *      parv[1] = subcommand: +/-/C/L/S
 *      parv[2] = nick list (for + and -)
 */
static void
m_monitor(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	switch (parv[1][0])
	{
	case '+':
		if (parc < 3 || EmptyString(parv[2]))
		{
			sendto_one(client_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "MONITOR");
			return;
		}
		add_monitor(source_p, parv[2]);
		break;

	case '-':
		if (parc < 3 || EmptyString(parv[2]))
		{
			sendto_one(client_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "MONITOR");
			return;
		}
		del_monitor(source_p, parv[2]);
		break;

	case 'C':
	case 'c':
		clear_monitor(source_p);
		break;

	case 'L':
	case 'l':
		list_monitor(source_p);
		break;

	case 'S':
	case 's':
		show_monitor_status(source_p);
		break;

	default:
		break;
	}
}
