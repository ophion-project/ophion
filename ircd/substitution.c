/*
 * ophion: an advanced internet relay chat daemon.
 * substitution.c: Variable substitution in format strings.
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

#include "stdinc.h"
#include "s_user.h"
#include "snomask.h"
#include "match.h"
#include "substitution.h"
#include "s_assert.h"

struct substitution_variable
{
	char *name;
	char *value;
};

void
substitution_append_var(op_dlink_list *varlist, const char *name, const char *value)
{
	struct substitution_variable *var = op_malloc(sizeof(struct substitution_variable));

	var->name  = op_strdup(name);
	var->value = op_strdup(value);

	op_dlinkAddAlloc(var, varlist);
}

void
substitution_free(op_dlink_list *varlist)
{
	op_dlink_node *nptr, *nptr2;

	OP_DLINK_FOREACH_SAFE(nptr, nptr2, varlist->head)
	{
		struct substitution_variable *var = nptr->data;

		op_dlinkDestroy(nptr, varlist);
		op_free(var->name);
		op_free(var->value);
		op_free(var);
	}
}

/* Expand ${varname} tokens in fmt using varlist, writing into a static buffer. */
char *
substitution_parse(const char *fmt, op_dlink_list *varlist)
{
	static char buf[BUFSIZE];
	char *out = buf;
	const char *end = buf + sizeof(buf) - 1;

	for(const char *p = fmt; *p != '\0' && out < end; p++)
	{
		if(*p != '$' || *(p + 1) != '{')
		{
			*out++ = *p;
			continue;
		}

		/* Parse ${varname} */
		char varname[BUFSIZE];
		char *vp = varname;
		p += 2; /* skip ${ */

		for(; *p != '\0' && *p != '}' && *p != '$'; p++)
		{
			if(vp < &varname[sizeof(varname) - 1])
				*vp++ = *p;
		}
		*vp = '\0';

		if(*p == '\0')
			break;

		/* Expand the variable */
		op_dlink_node *node;
		OP_DLINK_FOREACH(node, varlist->head)
		{
			struct substitution_variable *var = node->data;

			if(!op_strcasecmp(varname, var->name))
			{
				size_t remain = (size_t)(end - out);
				size_t vlen = strlen(var->value);

				if(vlen > remain)
					vlen = remain;

				memcpy(out, var->value, vlen);
				out += vlen;
				break;
			}
		}

		/* If closing brace was absent, stop expansion */
		if(*p != '}')
			break;
	}

	*out = '\0';
	return buf;
}
