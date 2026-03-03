/*
 * ophion: next-generation ircd.
 * privilege.c: Dynamic privilege set management.
 *
 * Copyright (c) 2008 William Pitcock <nenolod@dereferenced.org>
 * Copyright (C) 2025-2026 ophion development team
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice is present in all copies.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "stdinc.h"
#include "s_conf.h"
#include "privilege.h"
#include "numeric.h"
#include "s_assert.h"
#include "logger.h"
#include "send.h"

static op_dlink_list privilegeset_list;

int
privilegeset_in_set(struct PrivilegeSet *set, const char *priv)
{
	s_assert(set != NULL);
	s_assert(priv != NULL);

	/* Whole-word matching: privileges are space-separated tokens.
	 * A valid match must be bounded by start-of-string or space on
	 * the left, and end-of-string or space on the right, so that
	 * e.g. "oper:ban" does not accidentally satisfy "oper:ban_host". */
	size_t plen = strlen(priv);
	for(const char *p = set->privs; (p = strstr(p, priv)) != NULL; p += plen)
	{
		if((p == set->privs || p[-1] == ' ') &&
		   (p[plen] == '\0'  || p[plen] == ' '))
			return 1;
	}
	return 0;
}

static struct PrivilegeSet *
privilegeset_get_any(const char *name)
{
	s_assert(name != NULL);

	op_dlink_node *iter;
	OP_DLINK_FOREACH(iter, privilegeset_list.head)
	{
		struct PrivilegeSet *set = iter->data;
		if(!op_strcasecmp(set->name, name))
			return set;
	}
	return NULL;
}

struct PrivilegeSet *
privilegeset_set_new(const char *name, const char *privs, PrivilegeFlags flags)
{
	struct PrivilegeSet *set = privilegeset_get_any(name);

	if(set != NULL)
	{
		if(!(set->status & CONF_ILLEGAL))
			ilog(L_MAIN, "Duplicate privset %s", name);
		set->status &= ~CONF_ILLEGAL;
		op_free(set->privs);
	}
	else
	{
		set = op_malloc(sizeof(struct PrivilegeSet));
		set->status = 0;
		set->refs   = 0;
		set->name   = op_strdup(name);
		op_dlinkAdd(set, &set->node, &privilegeset_list);
	}

	set->privs = op_strdup(privs);
	set->flags = flags;
	return set;
}

struct PrivilegeSet *
privilegeset_extend(struct PrivilegeSet *parent, const char *name,
	const char *privs, PrivilegeFlags flags)
{
	s_assert(parent != NULL);
	s_assert(name   != NULL);
	s_assert(privs  != NULL);

	struct PrivilegeSet *set = privilegeset_get_any(name);

	if(set != NULL)
	{
		if(!(set->status & CONF_ILLEGAL))
			ilog(L_MAIN, "Duplicate privset %s", name);
		set->status &= ~CONF_ILLEGAL;
		op_free(set->privs);
	}
	else
	{
		set = op_malloc(sizeof(struct PrivilegeSet));
		set->status = 0;
		set->refs   = 0;
		set->name   = op_strdup(name);
		op_dlinkAdd(set, &set->node, &privilegeset_list);
	}

	size_t privs_len = strlen(parent->privs) + 1 + strlen(privs) + 1;
	set->privs = op_malloc(privs_len);
	snprintf(set->privs, privs_len, "%s %s", parent->privs, privs);
	set->flags = flags;

	return set;
}

struct PrivilegeSet *
privilegeset_get(const char *name)
{
	struct PrivilegeSet *set = privilegeset_get_any(name);

	if(set != NULL && set->status & CONF_ILLEGAL)
		return NULL;

	return set;
}

struct PrivilegeSet *
privilegeset_ref(struct PrivilegeSet *set)
{
	s_assert(set != NULL);
	set->refs++;
	return set;
}

void
privilegeset_unref(struct PrivilegeSet *set)
{
	s_assert(set != NULL);

	if(set->refs > 0)
		set->refs--;
	else
		ilog(L_MAIN, "refs on privset %s is already 0", set->name);

	if(set->refs == 0 && set->status & CONF_ILLEGAL)
	{
		op_dlinkDelete(&set->node, &privilegeset_list);
		op_free(set->name);
		op_free(set->privs);
		op_free(set);
	}
}

void
privilegeset_mark_all_illegal(void)
{
	op_dlink_node *iter;

	OP_DLINK_FOREACH(iter, privilegeset_list.head)
	{
		struct PrivilegeSet *set = iter->data;

		/* The "default" privset must remain available across rehash. */
		if(!strcmp(set->name, "default"))
			continue;

		set->status |= CONF_ILLEGAL;
		op_free(set->privs);
		set->privs = op_strdup("");
	}
}

void
privilegeset_delete_all_illegal(void)
{
	op_dlink_node *iter, *next;

	OP_DLINK_FOREACH_SAFE(iter, next, privilegeset_list.head)
	{
		struct PrivilegeSet *set = iter->data;
		privilegeset_ref(set);
		privilegeset_unref(set);
	}
}

void
privilegeset_report(struct Client *source_p)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, privilegeset_list.head)
	{
		struct PrivilegeSet *set = ptr->data;
		sendto_one_numeric(source_p, RPL_STATSDEBUG,
			"O :%s %s", set->name, set->privs);
	}
}
