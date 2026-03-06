/*
 * charybdis: an advanced ircd
 * substitution.c: parses substitution-keyword expansions
 *
 * Copyright (c) 2006-2007 William Pitcock <nenolod@nenolod.net>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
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
