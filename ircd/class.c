/*
 * ophion: next-generation ircd.
 * class.c: Connection class management.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 ircd-ratbox development team
 * Copyright (C) 2025-2026 ophion development team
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
#include "class.h"
#include "client.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "send.h"
#include "match.h"

op_dlink_list class_list;
struct Class *default_class;

struct Class *
make_class(void)
{
	struct Class *cls = op_malloc(sizeof(struct Class));

	ConFreq(cls)  = DEFAULT_CONNECTFREQUENCY;
	PingFreq(cls) = DEFAULT_PINGFREQUENCY;
	MaxUsers(cls) = 1;
	MaxSendq(cls) = DEFAULT_SENDQ;
	cls->ip_limits = op_malloc(IPLIM_HTAB_SIZE * sizeof(iplim_ent_t));

	return cls;
}

void
free_class(struct Class *cls)
{
	op_free(cls->ip_limits);
	op_free(cls->class_name);
	op_free(cls);
}

const char *
get_client_class(struct Client *target_p)
{
	if(target_p == NULL || IsMe(target_p))
		return "unknown";

	if(IsServer(target_p))
		return target_p->localClient->att_sconf->class_name;

	struct ConfItem *aconf = target_p->localClient->att_conf;

	if(aconf == NULL || aconf->className == NULL)
		return "default";

	return aconf->className;
}

int
get_client_ping(struct Client *target_p)
{
	int ping;

	if(IsServer(target_p))
	{
		ping = PingFreq(target_p->localClient->att_sconf->class);
	}
	else
	{
		struct ConfItem *aconf = target_p->localClient->att_conf;

		if(aconf != NULL && ClassPtr(aconf))
			ping = ConfPingFreq(aconf);
		else
			ping = DEFAULT_PINGFREQUENCY;
	}

	if(ping <= 0)
		ping = DEFAULT_PINGFREQUENCY;

	return ping;
}

int
get_con_freq(struct Class *clptr)
{
	return clptr ? ConFreq(clptr) : DEFAULT_CONNECTFREQUENCY;
}

void
add_class(struct Class *classptr)
{
	struct Class *tmpptr = find_class(classptr->class_name);

	if(tmpptr == default_class)
	{
		op_dlinkAddAlloc(classptr, &class_list);
		CurrUsers(classptr) = 0;
		return;
	}

	MaxUsers(tmpptr)      = MaxUsers(classptr);
	MaxLocal(tmpptr)      = MaxLocal(classptr);
	MaxGlobal(tmpptr)     = MaxGlobal(classptr);
	MaxIdent(tmpptr)      = MaxIdent(classptr);
	PingFreq(tmpptr)      = PingFreq(classptr);
	MaxSendq(tmpptr)      = MaxSendq(classptr);
	ConFreq(tmpptr)       = ConFreq(classptr);
	CidrIpv4Bitlen(tmpptr)= CidrIpv4Bitlen(classptr);
	CidrIpv6Bitlen(tmpptr)= CidrIpv6Bitlen(classptr);
	CidrAmount(tmpptr)    = CidrAmount(classptr);

	free_class(classptr);
}

struct Class *
find_class(const char *classname)
{
	if(classname == NULL)
		return default_class;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, class_list.head)
	{
		struct Class *cls = ptr->data;
		if(!strcmp(ClassName(cls), classname))
			return cls;
	}

	return default_class;
}

void
check_class(void)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, class_list.head)
	{
		struct Class *cls = ptr->data;
		if(MaxUsers(cls) < 0)
		{
			op_dlinkDestroy(ptr, &class_list);
			if(CurrUsers(cls) <= 0)
				free_class(cls);
		}
	}
}

void
initclass(void)
{
	default_class = make_class();
	ClassName(default_class) = op_strdup("default");
}

void
report_classes(struct Client *source_p)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, class_list.head)
	{
		struct Class *cls = ptr->data;
		sendto_one_numeric(source_p, RPL_STATSYLINE, form_str(RPL_STATSYLINE),
			ClassName(cls), PingFreq(cls), ConFreq(cls),
			MaxUsers(cls), MaxSendq(cls),
			MaxLocal(cls), MaxIdent(cls),
			MaxGlobal(cls), MaxIdent(cls),
			CurrUsers(cls));
	}

	sendto_one_numeric(source_p, RPL_STATSYLINE, form_str(RPL_STATSYLINE),
		ClassName(default_class), PingFreq(default_class), ConFreq(default_class),
		MaxUsers(default_class), MaxSendq(default_class),
		MaxLocal(default_class), MaxIdent(default_class),
		MaxGlobal(default_class), MaxIdent(default_class),
		CurrUsers(default_class));
}

long
get_sendq(struct Client *client_p)
{
	if(client_p == NULL || IsMe(client_p))
		return DEFAULT_SENDQ;

	if(IsServer(client_p))
		return MaxSendq(client_p->localClient->att_sconf->class);

	struct ConfItem *aconf = client_p->localClient->att_conf;

	if(aconf != NULL && aconf->status & CONF_CLIENT)
		return ConfMaxSendq(aconf);

	return DEFAULT_SENDQ;
}
