/*
 * libop: ophion support library.
 * op_radixtree.c: Dictionary-based information storage.
 *
 * Copyright (c) 2007-2016 William Pitcock <nenolod -at- dereferenced.org>
 * Copyright (c) 2007-2016 Jilles Tjoelker <jilles -at- stack.nl>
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

#include <libop_config.h>
#include <op_lib.h>
#include <op_radixtree.h>

op_dlink_list radixtree_list = {NULL, NULL, 0};

/* Patricia trie: each node tests nibble nibnum of the key.
 * nibnum values strictly increase towards the leaves.
 * nibnum == -1 marks a leaf. */

union op_radixtree_elem;
typedef union op_radixtree_elem op_radixtree_elem;
typedef struct op_radixtree_node op_radixtree_node;

struct op_radixtree
{
	void (*canonize_cb)(char *key);
	op_radixtree_elem *root;
	unsigned int count;
	char *id;
	op_dlink_node node;
};

#define BRANCHES 16
#define NIBBLE_VAL(key, n) (((key)[(n) / 2] >> (((n) & 1) ? 0 : 4)) & 0xF)

struct op_radixtree_node
{
	int nibnum;
	op_radixtree_elem *down[BRANCHES];
	op_radixtree_elem *parent;
	char parent_val;
};

struct op_radixtree_leaf
{
	int nibnum;  /* always -1 */
	void *data;
	char *key;
	op_radixtree_elem *parent;
	char parent_val;
};

union op_radixtree_elem
{
	int nibnum;
	op_radixtree_node node;
	op_radixtree_leaf leaf;
};

#define IS_LEAF(e) ((e)->nibnum == -1)

#define STATE_CUR(s)  ((s)->pspare[0])
#define STATE_NEXT(s) ((s)->pspare[1])

/* Return the leftmost leaf under delem. */
static op_radixtree_elem *
leftmost_leaf(op_radixtree_elem *delem)
{
	while (!IS_LEAF(delem))
	{
		for (int i = 0; i < BRANCHES; i++)
		{
			if (delem->node.down[i] != NULL)
			{
				delem = delem->node.down[i];
				break;
			}
		}
	}
	return delem;
}

op_radixtree *
op_radixtree_create(const char *name, void (*canonize_cb)(char *key))
{
	op_radixtree *tree = op_malloc(sizeof(op_radixtree));

	tree->canonize_cb = canonize_cb;
	tree->id          = op_strdup(name);
	tree->root        = NULL;
	tree->count       = 0;

	op_dlinkAdd(tree, &tree->node, &radixtree_list);

	return tree;
}

void
op_radixtree_shutdown(void)
{
	/* Nothing to do — memory is managed per-tree via op_malloc/op_free. */
}

void
op_radixtree_destroy(op_radixtree *tree,
		     void (*destroy_cb)(const char *key, void *data, void *priv),
		     void *priv)
{
	op_radixtree_iteration_state state;
	void *entry;

	lop_assert(tree != NULL);

	OP_RADIXTREE_FOREACH(entry, &state, tree)
	{
		op_radixtree_elem *cur = STATE_CUR(&state);

		if (destroy_cb != NULL)
			destroy_cb(cur->leaf.key, cur->leaf.data, priv);

		op_radixtree_delete(tree, cur->leaf.key);
	}

	op_dlinkDelete(&tree->node, &radixtree_list);
	op_free(tree->id);
	op_free(tree);
}

void
op_radixtree_foreach(op_radixtree *tree,
		     int (*cb)(const char *key, void *data, void *priv),
		     void *priv)
{
	op_radixtree_elem *cur, *next;
	int slot;

	lop_assert(tree != NULL);

	cur = tree->root;
	if (cur == NULL)
		return;

	if (IS_LEAF(cur))
	{
		if (cb != NULL)
			cb(cur->leaf.key, cur->leaf.data, priv);
		return;
	}

	slot = 0;
	do {
		do
			next = cur->node.down[slot++];
		while (next == NULL && slot < BRANCHES);

		if (next != NULL)
		{
			if (IS_LEAF(next))
			{
				if (cb != NULL)
					cb(next->leaf.key, next->leaf.data, priv);
			}
			else
			{
				cur  = next;
				slot = 0;
			}
		}

		while (slot >= BRANCHES)
		{
			slot = cur->node.parent_val;
			cur  = cur->node.parent;
			if (cur == NULL)
				break;
			slot++;
		}
	} while (cur != NULL);
}

void *
op_radixtree_search(op_radixtree *tree,
		    void *(*cb)(const char *key, void *data, void *priv),
		    void *priv)
{
	op_radixtree_elem *cur, *next;
	int slot;
	void *result = NULL;

	lop_assert(tree != NULL);

	cur = tree->root;
	if (cur == NULL)
		return NULL;

	if (IS_LEAF(cur))
	{
		if (cb != NULL)
			return cb(cur->leaf.key, cur->leaf.data, priv);
		return NULL;
	}

	slot = 0;
	for (;;)
	{
		do
			next = cur->node.down[slot++];
		while (next == NULL && slot < BRANCHES);

		if (next != NULL)
		{
			if (IS_LEAF(next))
			{
				if (cb != NULL)
					result = cb(next->leaf.key, next->leaf.data, priv);
				if (result != NULL)
					break;
			}
			else
			{
				cur  = next;
				slot = 0;
			}
		}

		while (slot >= BRANCHES)
		{
			slot = cur->node.parent_val;
			cur  = cur->node.parent;
			if (cur == NULL)
				break;
			slot++;
		}

		if (cur == NULL)
			break;
	}

	return result;
}

void
op_radixtree_foreach_start(op_radixtree *tree, op_radixtree_iteration_state *state)
{
	if (tree == NULL)
		return;

	lop_assert(state != NULL);

	STATE_NEXT(state) = tree->root != NULL ? leftmost_leaf(tree->root) : NULL;
	STATE_CUR(state)  = STATE_NEXT(state);

	if (STATE_NEXT(state) == NULL)
		return;

	op_radixtree_foreach_next(tree, state);
}

void *
op_radixtree_foreach_cur(op_radixtree *tree, op_radixtree_iteration_state *state)
{
	if (tree == NULL)
		return NULL;

	lop_assert(state != NULL);

	return STATE_CUR(state) != NULL
	       ? ((op_radixtree_leaf *)STATE_CUR(state))->data
	       : NULL;
}

void
op_radixtree_foreach_next(op_radixtree *tree, op_radixtree_iteration_state *state)
{
	op_radixtree_leaf *leaf;
	op_radixtree_elem *cur, *next;
	int slot;

	if (tree == NULL)
		return;

	lop_assert(state != NULL);

	if (STATE_CUR(state) == NULL)
		return;

	STATE_CUR(state) = STATE_NEXT(state);

	if (STATE_NEXT(state) == NULL)
		return;

	leaf = STATE_NEXT(state);
	cur  = leaf->parent;
	slot = leaf->parent_val;

	while (cur != NULL)
	{
		do
			next = cur->node.down[slot++];
		while (next == NULL && slot < BRANCHES);

		if (next != NULL)
		{
			if (IS_LEAF(next))
			{
				if (&next->leaf != leaf)
				{
					if (strcmp(next->leaf.key, leaf->key) < 0)
					{
						STATE_NEXT(state) = NULL;
						return;
					}
					STATE_NEXT(state) = next;
					return;
				}
			}
			else
			{
				cur  = next;
				slot = 0;
			}
		}

		while (slot >= BRANCHES)
		{
			slot = cur->node.parent_val;
			cur  = cur->node.parent;
			if (cur == NULL)
				break;
			slot++;
		}
	}

	STATE_NEXT(state) = NULL;
}

/* Canonize key into a stack buffer if short, or a heap allocation if long. */
op_radixtree_leaf *
op_radixtree_elem_find(op_radixtree *tree, const char *key, int fuzzy)
{
	char stackbuf[256];
	char *heapbuf = NULL;
	const char *ckey;
	op_radixtree_elem *cur;
	size_t keylen;
	int nibble;

	lop_assert(tree != NULL);
	lop_assert(key != NULL);

	keylen = strlen(key);

	if (tree->canonize_cb == NULL)
	{
		ckey = key;
	}
	else if (keylen < sizeof(stackbuf))
	{
		op_strlcpy(stackbuf, key, sizeof stackbuf);
		tree->canonize_cb(stackbuf);
		ckey = stackbuf;
	}
	else
	{
		heapbuf = op_strdup(key);
		tree->canonize_cb(heapbuf);
		ckey = heapbuf;
	}

	cur = tree->root;

	while (cur != NULL && !IS_LEAF(cur))
	{
		nibble = (size_t)(cur->nibnum / 2) < keylen ? NIBBLE_VAL(ckey, cur->nibnum) : 0;
		cur    = cur->node.down[nibble];
	}

	if (cur != NULL && !fuzzy && strcmp(cur->leaf.key, ckey) != 0)
		cur = NULL;

	op_free(heapbuf);

	return cur != NULL ? &cur->leaf : NULL;
}

op_radixtree_leaf *
op_radixtree_elem_add(op_radixtree *tree, const char *key, void *data)
{
	char *ckey;
	op_radixtree_elem *cur, *prev, *newnode, **slot;
	size_t keylen;
	int nibble, i, j;

	lop_assert(tree != NULL);
	lop_assert(key != NULL);
	lop_assert(data != NULL);

	keylen = strlen(key);
	ckey   = op_strdup(key);

	if (ckey == NULL)
		return NULL;

	if (tree->canonize_cb != NULL)
		tree->canonize_cb(ckey);

	/* Walk to where the new key would sit. */
	prev   = NULL;
	nibble = BRANCHES + 2; /* sentinel */
	cur    = tree->root;

	while (cur != NULL && !IS_LEAF(cur))
	{
		prev   = cur;
		nibble = (size_t)(cur->nibnum / 2) < keylen ? NIBBLE_VAL(ckey, cur->nibnum) : 0;
		cur    = cur->node.down[nibble];
	}

	/* Duplicate key? */
	if (cur != NULL && strcmp(cur->leaf.key, ckey) == 0)
	{
		op_free(ckey);
		return NULL;
	}

	/* Get a leaf to compare nibbles with. */
	if (cur == NULL && prev != NULL)
		cur = leftmost_leaf(prev);

	/* Empty tree: just insert a single leaf. */
	if (cur == NULL)
	{
		lop_assert(prev == NULL && tree->count == 0);

		/* Allocate only the leaf variant of the union: all accesses below
		 * use the leaf member, so no out-of-bounds read/write occurs.
		 * GCC -Warray-bounds fires because the pointer type is the full
		 * union; suppress it for these initialisation lines. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
		op_radixtree_elem *leaf = op_malloc(sizeof(op_radixtree_leaf));
		lop_assert(leaf != NULL);
		leaf->nibnum    = -1;
		leaf->leaf.data = data;
		leaf->leaf.key  = ckey;
		leaf->leaf.parent     = NULL;
		leaf->leaf.parent_val = (char)nibble;
#pragma GCC diagnostic pop

		tree->root  = leaf;
		tree->count = 1;
		return &leaf->leaf;
	}

	/* Find the first nibble where the new key and the existing leaf differ. */
	for (i = 0; NIBBLE_VAL(ckey, i) == NIBBLE_VAL(cur->leaf.key, i); i++)
		;

	/* Walk back up to find the correct insertion point. */
	while (prev != NULL && prev->nibnum > i)
	{
		nibble = prev->node.parent_val;
		prev   = prev->node.parent;
	}

	if (prev == NULL || prev->nibnum < i)
	{
		/* Need a new internal node between prev and the subtree below. */
		newnode = op_malloc(sizeof(op_radixtree_node));
		lop_assert(newnode != NULL);
		newnode->nibnum           = i;
		newnode->node.parent      = prev;
		newnode->node.parent_val  = (char)nibble;

		for (j = 0; j < BRANCHES; j++)
			newnode->node.down[j] = NULL;

		/* Reparent the existing subtree under the new node. */
		op_radixtree_elem *existing = (prev == NULL) ? tree->root : prev->node.down[nibble];
		int ev = NIBBLE_VAL(cur->leaf.key, i);
		newnode->node.down[ev] = existing;

		if (IS_LEAF(existing))
			existing->leaf.parent = newnode, existing->leaf.parent_val = (char)ev;
		else
			existing->node.parent = newnode, existing->node.parent_val = (char)ev;

		if (prev == NULL)
			tree->root = newnode;
		else
			prev->node.down[nibble] = newnode;
	}
	else
	{
		/* nibnum matches exactly — reuse the existing node. */
		lop_assert(prev->nibnum == i);
		newnode = prev;
	}

	/* Insert the new leaf. */
	int lv = NIBBLE_VAL(ckey, i);
	slot = &newnode->node.down[lv];
	lop_assert(*slot == NULL);

	/* Same reasoning as above: leaf-only allocation, leaf-only access. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
	*slot = op_malloc(sizeof(op_radixtree_leaf));
	lop_assert(*slot != NULL);
	(*slot)->nibnum          = -1;
	(*slot)->leaf.data       = data;
	(*slot)->leaf.key        = ckey;
	(*slot)->leaf.parent     = newnode;
	(*slot)->leaf.parent_val = (char)lv;
#pragma GCC diagnostic pop

	tree->count++;
	return &(*slot)->leaf;
}

int
op_radixtree_add(op_radixtree *tree, const char *key, void *data)
{
	return op_radixtree_elem_add(tree, key, data) != NULL;
}

void
op_radixtree_elem_delete(op_radixtree *tree, op_radixtree_leaf *leaf)
{
	op_radixtree_elem *delem, *parent, *sibling;
	int slot, used, i;

	lop_assert(tree != NULL);
	lop_assert(leaf != NULL);

	delem  = (op_radixtree_elem *)leaf;
	slot   = delem->leaf.parent_val;
	parent = delem->leaf.parent;

	op_free(delem->leaf.key);
	op_free(delem);

	if (parent == NULL)
	{
		tree->root  = NULL;
		tree->count = 0;
		return;
	}

	parent->node.down[slot] = NULL;

	/* Count remaining children. */
	used = -1;
	for (i = 0; i < BRANCHES; i++)
	{
		if (parent->node.down[i] != NULL)
			used = (used == -1) ? i : -2;
	}

	lop_assert(used == -2 || used >= 0);

	if (used >= 0)
	{
		/* Single remaining child: collapse this node. */
		sibling = parent->node.down[used];
		int pslot  = parent->node.parent_val;
		op_radixtree_elem *grandparent = parent->node.parent;

		if (grandparent != NULL)
			grandparent->node.down[pslot] = sibling;
		else
			tree->root = sibling;

		if (IS_LEAF(sibling))
			sibling->leaf.parent = grandparent, sibling->leaf.parent_val = (char)pslot;
		else
			sibling->node.parent = grandparent, sibling->node.parent_val = (char)pslot;

		op_free(parent);
	}

	tree->count--;
}

void *
op_radixtree_delete(op_radixtree *tree, const char *key)
{
	op_radixtree_leaf *leaf = op_radixtree_elem_find(tree, key, 0);

	if (leaf == NULL)
		return NULL;

	void *data = leaf->data;
	op_radixtree_elem_delete(tree, leaf);
	return data;
}

void *
op_radixtree_retrieve(op_radixtree *tree, const char *key)
{
	op_radixtree_leaf *leaf = op_radixtree_elem_find(tree, key, 0);
	return leaf != NULL ? leaf->data : NULL;
}

void
op_radixtree_foreach_start_from(op_radixtree *tree,
				op_radixtree_iteration_state *state,
				const char *key)
{
	lop_assert(tree != NULL);
	lop_assert(state != NULL);

	if (key != NULL)
	{
		STATE_NEXT(state) = op_radixtree_elem_find(tree, key, 1);
		STATE_CUR(state)  = STATE_NEXT(state);
		op_radixtree_foreach_next(tree, state);
	}
	else
		op_radixtree_foreach_start(tree, state);
}

const char *
op_radixtree_elem_get_key(op_radixtree_leaf *leaf)
{
	lop_assert(leaf != NULL);
	return leaf->key;
}

void
op_radixtree_elem_set_data(op_radixtree_leaf *leaf, void *data)
{
	lop_assert(leaf != NULL);
	leaf->data = data;
}

void *
op_radixtree_elem_get_data(op_radixtree_leaf *leaf)
{
	lop_assert(leaf != NULL);
	return leaf->data;
}

size_t
op_radixtree_size(op_radixtree *tree)
{
	lop_assert(tree != NULL);
	return tree->count;
}

static int
depth_sum(op_radixtree_elem *elem, int depth, int *maxdepth)
{
	int total = 0;

	if (depth > *maxdepth)
		*maxdepth = depth;

	if (depth == 0)
	{
		if (IS_LEAF(elem))
			lop_assert(elem->leaf.parent == NULL);
		else
			lop_assert(elem->node.parent == NULL);
	}

	if (IS_LEAF(elem))
		return depth;

	for (int v = 0; v < BRANCHES; v++)
	{
		op_radixtree_elem *child = elem->node.down[v];
		if (child == NULL)
			continue;

		total += depth_sum(child, depth + 1, maxdepth);

		if (IS_LEAF(child))
		{
			lop_assert(child->leaf.parent == elem);
			lop_assert(child->leaf.parent_val == v);
		}
		else
		{
			lop_assert(child->node.parent == elem);
			lop_assert(child->node.parent_val == v);
			lop_assert(child->node.nibnum > elem->node.nibnum);
		}
	}

	return total;
}

void
op_radixtree_stats(op_radixtree *tree,
		   void (*cb)(const char *line, void *priv),
		   void *priv)
{
	char buf[256];
	int depth_total, maxdepth;

	lop_assert(tree != NULL);

	maxdepth = 0;

	if (tree->count > 0)
	{
		depth_total = depth_sum(tree->root, 0, &maxdepth);
		snprintf(buf, sizeof buf, "%-30s %-15s %-10u %-10d %-10d %-10d",
			 tree->id, "RADIX", tree->count,
			 depth_total, depth_total / (int)tree->count, maxdepth);
	}
	else
		snprintf(buf, sizeof buf, "%-30s %-15s %-10s %-10s %-10s %-10s",
			 tree->id, "RADIX", "0", "0", "0", "0");

	cb(buf, priv);
}

void
op_radixtree_stats_walk(void (*cb)(const char *line, void *priv), void *priv)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, radixtree_list.head)
		op_radixtree_stats(ptr->data, cb, priv);
}
