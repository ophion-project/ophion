/*
 * Copyright (c) 2012 William Pitcock <nenolod@dereferenced.org>.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice is present in all copies.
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
#include "capability.h"
#include "op_dictionary.h"
#include "s_assert.h"

static op_dlink_list capability_indexes = { NULL, NULL, 0 };

struct CapabilityEntry *
capability_find(struct CapabilityIndex *idx, const char *cap)
{
	s_assert(idx != NULL);
	if (cap == NULL)
		return NULL;

	return op_dictionary_retrieve(idx->cap_dict, cap);
}

unsigned int
capability_get(struct CapabilityIndex *idx, const char *cap, void **ownerdata)
{
	s_assert(idx != NULL);
	if (cap == NULL)
		return 0;

	struct CapabilityEntry *entry = op_dictionary_retrieve(idx->cap_dict, cap);
	if (entry != NULL && !(entry->flags & CAP_ORPHANED))
	{
		if (ownerdata != NULL)
			*ownerdata = entry->ownerdata;
		return (1u << entry->value);
	}

	return 0;
}

unsigned int
capability_put(struct CapabilityIndex *idx, const char *cap, void *ownerdata)
{
	s_assert(idx != NULL);
	if (!idx->highest_bit)
		return 0xFFFFFFFF;

	struct CapabilityEntry *entry = op_dictionary_retrieve(idx->cap_dict, cap);
	if (entry != NULL)
	{
		entry->flags &= ~CAP_ORPHANED;
		if (ownerdata != NULL)
		{
			s_assert(entry->ownerdata == NULL);
			entry->ownerdata = ownerdata;
		}
		return (1u << entry->value);
	}

	entry = op_malloc(sizeof(struct CapabilityEntry));
	entry->cap = op_strdup(cap);
	entry->flags = 0;
	entry->value = idx->highest_bit;
	entry->ownerdata = ownerdata;

	op_dictionary_add(idx->cap_dict, entry->cap, entry);

	idx->highest_bit++;
	if (idx->highest_bit % (sizeof(unsigned int) * 8) == 0)
		idx->highest_bit = 0;

	return (1u << entry->value);
}

unsigned int
capability_put_anonymous(struct CapabilityIndex *idx)
{
	s_assert(idx != NULL);
	if (!idx->highest_bit)
		return 0xFFFFFFFF;

	unsigned int value = 1u << idx->highest_bit;
	idx->highest_bit++;
	if (idx->highest_bit % (sizeof(unsigned int) * 8) == 0)
		idx->highest_bit = 0;

	return value;
}

void
capability_orphan(struct CapabilityIndex *idx, const char *cap)
{
	s_assert(idx != NULL);

	struct CapabilityEntry *entry = op_dictionary_retrieve(idx->cap_dict, cap);
	if (entry != NULL)
	{
		entry->flags &= ~CAP_REQUIRED;
		entry->flags |= CAP_ORPHANED;
		entry->ownerdata = NULL;
	}
}

void
capability_require(struct CapabilityIndex *idx, const char *cap)
{
	s_assert(idx != NULL);

	struct CapabilityEntry *entry = op_dictionary_retrieve(idx->cap_dict, cap);
	if (entry != NULL)
		entry->flags |= CAP_REQUIRED;
}

static void
capability_destroy(op_dictionary_element *delem, void *privdata)
{
	s_assert(delem != NULL);

	struct CapabilityEntry *entry = delem->data;
	op_free((char *)entry->cap);
	op_free(entry);
}

struct CapabilityIndex *
capability_index_create(const char *name)
{
	struct CapabilityIndex *idx = op_malloc(sizeof(struct CapabilityIndex));
	idx->name = name;
	idx->cap_dict = op_dictionary_create(name, op_dict_strcasecmp);
	idx->highest_bit = 1;

	op_dlinkAdd(idx, &idx->node, &capability_indexes);

	return idx;
}

void
capability_index_destroy(struct CapabilityIndex *idx)
{
	s_assert(idx != NULL);

	op_dlinkDelete(&idx->node, &capability_indexes);
	op_dictionary_destroy(idx->cap_dict, capability_destroy, NULL);
	op_free(idx);
}

const char *
capability_index_list(struct CapabilityIndex *idx, unsigned int cap_mask)
{
	s_assert(idx != NULL);

	static char buf[BUFSIZE];
	char *t = buf;
	char *end = buf + sizeof(buf) - 1;

	*t = '\0';

	op_dictionary_iter iter;
	struct CapabilityEntry *entry;
	OP_DICTIONARY_FOREACH(entry, &iter, idx->cap_dict)
	{
		if ((1u << entry->value) & cap_mask)
		{
			size_t cap_len = strlen(entry->cap);
			/* +1 for space; stop before overflowing */
			if (t + cap_len + 1 >= end)
				break;
			memcpy(t, entry->cap, cap_len);
			t += cap_len;
			*t++ = ' ';
		}
	}

	/* Strip trailing space (or handle empty result). */
	if (t > buf)
		t--;
	*t = '\0';

	return buf;
}

unsigned int
capability_index_mask(struct CapabilityIndex *idx)
{
	s_assert(idx != NULL);

	op_dictionary_iter iter;
	struct CapabilityEntry *entry;
	unsigned int mask = 0;

	OP_DICTIONARY_FOREACH(entry, &iter, idx->cap_dict)
	{
		if (!(entry->flags & CAP_ORPHANED))
			mask |= (1u << entry->value);
	}

	return mask;
}

unsigned int
capability_index_get_required(struct CapabilityIndex *idx)
{
	s_assert(idx != NULL);

	op_dictionary_iter iter;
	struct CapabilityEntry *entry;
	unsigned int mask = 0;

	OP_DICTIONARY_FOREACH(entry, &iter, idx->cap_dict)
	{
		if (!(entry->flags & CAP_ORPHANED) && (entry->flags & CAP_REQUIRED))
			mask |= (1u << entry->value);
	}

	return mask;
}

void
capability_index_stats(void (*cb)(const char *line, void *privdata), void *privdata)
{
	char buf[BUFSIZE];

	op_dlink_node *node;
	OP_DLINK_FOREACH(node, capability_indexes.head)
	{
		struct CapabilityIndex *idx = node->data;

		const unsigned int total_bits = sizeof(unsigned int) * 8;
		/*
		 * highest_bit wraps to 0 when the index is completely full (all 31
		 * allocatable bits used — bit 0 is reserved as the sentinel).
		 * Guard against unsigned underflow in both the "allocated" and
		 * "remaining" display values.
		 */
		const unsigned int allocated = (idx->highest_bit > 0)
			? (idx->highest_bit - 1) : (total_bits - 1);
		const unsigned int remaining = (idx->highest_bit > 0)
			? (total_bits - idx->highest_bit) : 0;

		snprintf(buf, sizeof buf, "'%s': allocated bits - %u", idx->name, allocated);
		cb(buf, privdata);

		op_dictionary_iter iter;
		struct CapabilityEntry *entry;
		OP_DICTIONARY_FOREACH(entry, &iter, idx->cap_dict)
		{
			snprintf(buf, sizeof buf, "bit %d: '%s'", entry->value, entry->cap);
			cb(buf, privdata);
		}

		snprintf(buf, sizeof buf, "'%s': remaining bits - %u", idx->name, remaining);
		cb(buf, privdata);
	}

	snprintf(buf, sizeof buf, "%ld capability indexes", op_dlink_list_length(&capability_indexes));
	cb(buf, privdata);
}
