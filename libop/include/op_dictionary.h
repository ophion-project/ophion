/*
 * libop: ophion support library.
 * op_dictionary.h: Dictionary-based storage.
 *
 * Copyright (c) 2007 William Pitcock <nenolod -at- sacredspiral.co.uk>
 * Copyright (c) 2007 Jilles Tjoelker <jilles -at- stack.nl>
 * Copyright (c) 2025 ophion development team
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

#ifndef LIBOP_DICTIONARY_H
#define LIBOP_DICTIONARY_H


typedef struct op_dictionary op_dictionary;
typedef struct op_dictionary_element op_dictionary_element;
typedef struct op_dictionary_iter op_dictionary_iter;

struct op_dictionary;

typedef int (*DCF)(const void *a, const void *b);

/* DCF-compatible wrapper around op_strcasecmp.
 * Use this as the comparator when dictionary keys are C strings, so that
 * the pointer types satisfy DCF without requiring an unsafe cast. */
static inline int op_dict_strcasecmp(const void *a, const void *b)
{
	/* op_strcasecmp is declared in op_tools.h, always included before
	 * op_dictionary.h via op_lib.h / stdinc.h. */
	extern int op_strcasecmp(const char *, const char *);
	return op_strcasecmp((const char *)a, (const char *)b);
}

struct op_dictionary_element
{
	op_dictionary_element *left, *right, *prev, *next;
	void *data;
	const void *key;
	int position;
};

struct op_dictionary_iter
{
	op_dictionary_element *cur, *next;
};

/*
 * this is a convenience macro for inlining iteration of dictionaries.
 */
#define OP_DICTIONARY_FOREACH(element, state, dict) for (op_dictionary_foreach_start((dict), (state)); (element = op_dictionary_foreach_cur((dict), (state))); op_dictionary_foreach_next((dict), (state)))

/*
 * op_dictionary_create_named() creates a new dictionary tree which has a name.
 * name is the name, compare_cb is the comparator.
 */
extern op_dictionary *op_dictionary_create(const char *name, DCF compare_cb);

/*
 * op_dictionary_set_comparator_func() resets the comparator used for lookups and
 * insertions in the DTree structure.
 */
extern void op_dictionary_set_comparator_func(op_dictionary *dict,
	DCF compare_cb);

/*
 * op_dictionary_get_comparator_func() returns the comparator used for lookups and
 * insertions in the DTree structure.
 */
extern DCF op_dictionary_get_comparator_func(op_dictionary *dict);

/*
 * op_dictionary_get_linear_index() returns the linear index of an object in the
 * DTree structure.
 */
extern int op_dictionary_get_linear_index(op_dictionary *dict, const void *key);

/*
 * op_dictionary_destroy() destroys all entries in a dtree, and also optionally calls
 * a defined callback function to destroy any data attached to it.
 */
extern void op_dictionary_destroy(op_dictionary *dtree,
	void (*destroy_cb)(op_dictionary_element *delem, void *privdata),
	void *privdata);

/*
 * op_dictionary_foreach() iterates all entries in a dtree, and also optionally calls
 * a defined callback function to use any data attached to it.
 *
 * To shortcircuit iteration, return non-zero from the callback function.
 */
extern void op_dictionary_foreach(op_dictionary *dtree,
	int (*foreach_cb)(op_dictionary_element *delem, void *privdata),
	void *privdata);

/*
 * op_dictionary_search() iterates all entries in a dtree, and also optionally calls
 * a defined callback function to use any data attached to it.
 *
 * When the object is found, a non-NULL is returned from the callback, which results
 * in that object being returned to the user.
 */
extern void *op_dictionary_search(op_dictionary *dtree,
	void *(*foreach_cb)(op_dictionary_element *delem, void *privdata),
	void *privdata);

/*
 * op_dictionary_foreach_start() begins an iteration over all items
 * keeping state in the given struct. If there is only one iteration
 * in progress at a time, it is permitted to remove the current element
 * of the iteration (but not any other element).
 */
extern void op_dictionary_foreach_start(op_dictionary *dtree,
	op_dictionary_iter *state);

/*
 * op_dictionary_foreach_cur() returns the current element of the iteration,
 * or NULL if there are no more elements.
 */
extern void *op_dictionary_foreach_cur(op_dictionary *dtree,
	op_dictionary_iter *state);

/*
 * op_dictionary_foreach_next() moves to the next element.
 */
extern void op_dictionary_foreach_next(op_dictionary *dtree,
	op_dictionary_iter *state);

/*
 * op_dictionary_add() adds a key->value entry to the dictionary tree.
 */
extern op_dictionary_element *op_dictionary_add(op_dictionary *dtree, const void *key, void *data);

/*
 * op_dictionary_find() returns a op_dictionary_element container from a dtree for key 'key'.
 */
extern op_dictionary_element *op_dictionary_find(op_dictionary *dtree, const void *key);

/*
 * op_dictionary_find() returns data from a dtree for key 'key'.
 */
extern void *op_dictionary_retrieve(op_dictionary *dtree, const void *key);

/*
 * op_dictionary_delete() deletes a key->value entry from the dictionary tree.
 */
extern void *op_dictionary_delete(op_dictionary *dtree, const void *key);

/*
 * op_dictionary_size() returns the number of elements in a dictionary tree.
 */
extern unsigned int op_dictionary_size(op_dictionary *dtree);

void op_dictionary_stats(op_dictionary *dict, void (*cb)(const char *line, void *privdata), void *privdata);
void op_dictionary_stats_walk(void (*cb)(const char *line, void *privdata), void *privdata);

#ifndef _WIN32

#define OP_POINTER_TO_INT(x)		((int32_t) (long) (x))
#define OP_INT_TO_POINTER(x)		((void *) (long) (int32_t) (x))

#define OP_POINTER_TO_UINT(x)		((uint32_t) (unsigned long) (x))
#define OP_UINT_TO_POINTER(x)		((void *) (unsigned long) (uint32_t) (x))

#else

#define OP_POINTER_TO_INT(x)		((int32_t) (unsigned long long) (x))
#define OP_INT_TO_POINTER(x)		((void *) (unsigned long long) (int32_t) (x))

#define OP_POINTER_TO_UINT(x)		((uint32_t) (unsigned long long) (x))
#define OP_UINT_TO_POINTER(x)		((void *) (unsigned long long) (uint32_t) (x))

#endif /* _WIN32 */

static inline int op_int32cmp(const void *a, const void *b)
{
	return OP_POINTER_TO_INT(b) - OP_POINTER_TO_INT(a);
}

static inline int op_uint32cmp(const void *a, const void *b)
{
	return OP_POINTER_TO_UINT(b) - OP_POINTER_TO_UINT(a);
}

#endif /* LIBOP_DICTIONARY_H */
