/*
 * ophion: an advanced internet relay chat daemon.
 * op_radixtree.h: Patricia radix trie interface.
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

#ifndef LIBOP_RADIXTREE_H
#define LIBOP_RADIXTREE_H

struct op_radixtree;		/* defined in src/op_radixtree.c */

struct op_radixtree_leaf;	/* defined in src/op_radixtree.c */

typedef struct op_radixtree op_radixtree;
typedef struct op_radixtree_leaf op_radixtree_leaf;
typedef struct op_radixtree_iteration_state op_radixtree_iteration_state;

/*
 * struct op_radixtree_iteration_state, private.
 */
struct op_radixtree_iteration_state
{
	op_radixtree_leaf *cur, *next;
	void *pspare[4];
	int ispare[4];
};

/*
 * this is a convenience macro for inlining iteration of dictionaries.
 */
#define OP_RADIXTREE_FOREACH(element, state, dict) \
	for (op_radixtree_foreach_start((dict), (state)); (element = op_radixtree_foreach_cur((dict), (state))); op_radixtree_foreach_next((dict), (state)))

#define OP_RADIXTREE_FOREACH_FROM(element, state, dict, key) \
	for (op_radixtree_foreach_start_from((dict), (state), (key)); (element = op_radixtree_foreach_cur((dict), (state))); op_radixtree_foreach_next((dict), (state)))

/*
 * op_radixtree_create() creates a new radix tree with the given name.
 * canonize_cb is an optional key-canonising function (pass NULL for none).
 */

extern op_radixtree *op_radixtree_create(const char *name, void (*canonize_cb)(char *key));

/*
 * op_radixtree_shutdown() deallocates all heaps used by radix trees.  This is
 * useful on embedded devices with little memory, and/or when you know you won't
 * need any more radix trees.
 */
extern void op_radixtree_shutdown(void);

/*
 * op_radixtree_destroy() destroys all entries in a dtree, and also optionally calls
 * a defined callback function to destroy any data attached to it.
 */
extern void op_radixtree_destroy(op_radixtree *dtree, void (*destroy_cb)(const char *key, void *data, void *privdata), void *privdata);

/*
 * op_radixtree_foreach() iterates all entries in a dtree, and also optionally calls
 * a defined callback function to use any data attached to it.
 *
 * To shortcircuit iteration, return non-zero from the callback function.
 */
extern void op_radixtree_foreach(op_radixtree *dtree, int (*foreach_cb)(const char *key, void *data, void *privdata), void *privdata);

/*
 * op_radixtree_search() iterates all entries in a dtree, and also optionally calls
 * a defined callback function to use any data attached to it.
 *
 * When the object is found, a non-NULL is returned from the callback, which results
 * in that object being returned to the user.
 */
extern void *op_radixtree_search(op_radixtree *dtree, void *(*foreach_cb)(const char *key, void *data, void *privdata), void *privdata);

/*
 * op_radixtree_foreach_start() begins an iteration over all items
 * keeping state in the given struct. If there is only one iteration
 * in progress at a time, it is permitted to remove the current element
 * of the iteration (but not any other element).
 */
extern void op_radixtree_foreach_start(op_radixtree *dtree, op_radixtree_iteration_state *state);

/*
 * op_radixtree_foreach_start_from() begins an iteration over all items,
 * starting with the item specified by `key`.  If there is only one iteration
 * in progress at a time, it is permitted to remove the current element
 * of the iteration (but not any other element).
 * Use NULL as a key to have it start at the beginning.
 */
extern void op_radixtree_foreach_start_from(op_radixtree *dtree, op_radixtree_iteration_state *state, const char *key);

/*
 * op_radixtree_foreach_cur() returns the current element of the iteration,
 * or NULL if there are no more elements.
 */
extern void *op_radixtree_foreach_cur(op_radixtree *dtree, op_radixtree_iteration_state *state);

/*
 * op_radixtree_foreach_next() moves to the next element.
 */
extern void op_radixtree_foreach_next(op_radixtree *dtree, op_radixtree_iteration_state *state);

/*
 * op_radixtree_add() adds a key->value entry to the radix tree.
 */
extern int op_radixtree_add(op_radixtree *dtree, const char *key, void *data);

/*
 * op_radixtree_retrieve() returns data from a dtree for key 'key'.
 */
extern void *op_radixtree_retrieve(op_radixtree *dtree, const char *key);

/*
 * op_radixtree_delete() deletes a key->value entry from the radix tree.
 */
extern void *op_radixtree_delete(op_radixtree *dtree, const char *key);

/* Low-level functions */
op_radixtree_leaf *op_radixtree_elem_add(op_radixtree *dtree, const char *key, void *data);
op_radixtree_leaf *op_radixtree_elem_find(op_radixtree *dtree, const char *key, int fuzzy);
void op_radixtree_elem_delete(op_radixtree *dtree, op_radixtree_leaf *elem);
const char *op_radixtree_elem_get_key(op_radixtree_leaf *elem);
void op_radixtree_elem_set_data(op_radixtree_leaf *elem, void *data);
void *op_radixtree_elem_get_data(op_radixtree_leaf *elem);

unsigned int op_radixtree_size(op_radixtree *dict);
void op_radixtree_stats(op_radixtree *dict, void (*cb)(const char *line, void *privdata), void *privdata);
void op_radixtree_stats_walk(void (*cb)(const char *line, void *privdata), void *privdata);

#endif /* LIBOP_RADIXTREE_H */
