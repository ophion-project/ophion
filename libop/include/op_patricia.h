/*
 * Dave Plonka <plonka@doit.wisc.edu>
 *
 * This product includes software developed by the University of Michigan,
 * Merit Network, Inc., and their contributors.
 *
 * This file had been called "radix.h" in the MRT sources.
 *
 * I renamed it to "patricia.h" since it's not an implementation of a general
 * radix trie.  Also, pulled in various requirements from "mrt.h" and added
 * some other things it could be used as a standalone API.
 */

#ifndef LIBOP_PATRICIA_H
#define LIBOP_PATRICIA_H

#ifndef INET6_ADDRSTRLEN
#define INET6_ADDRSTRLEN 46
#endif

#define op_prefix_touchar(prefix) ((unsigned char *)&(prefix)->add.sin)
#define MAXLINE 1024
#define BIT_TEST(f, b)  ((f) & (b))

typedef struct _op_prefix_t
{
	unsigned short family;	/* AF_INET | AF_INET6 */
	unsigned short bitlen;	/* same as mask? */
	int ref_count;		/* reference count */
	union
	{
		struct in_addr sin;
		struct in6_addr sin6;
	}
	add;
}
op_prefix_t;


typedef struct _op_patricia_node_t
{
	unsigned int bit;	/* flag if this node used */
	op_prefix_t *prefix;	/* who we are in patricia tree */
	struct _op_patricia_node_t *l, *r;	/* left and right children */
	struct _op_patricia_node_t *parent;	/* may be used */
	void *data;
}
op_patricia_node_t;

typedef struct _op_patricia_tree_t
{
	op_patricia_node_t *head;
	unsigned int maxbits;	/* for IP, 32 bit addresses */
	int num_active_node;	/* for debug purpose */
}
op_patricia_tree_t;


op_patricia_node_t *op_match_ip(op_patricia_tree_t *tree, struct sockaddr *ip);
op_patricia_node_t *op_match_ip_exact(op_patricia_tree_t *tree, struct sockaddr *ip,
				      unsigned int len);
op_patricia_node_t *op_match_string(op_patricia_tree_t *tree, const char *string);
op_patricia_node_t *op_match_exact_string(op_patricia_tree_t *tree, const char *string);
op_patricia_node_t *op_patricia_search_exact(op_patricia_tree_t *patricia, op_prefix_t *prefix);
op_patricia_node_t *op_patricia_search_best(op_patricia_tree_t *patricia, op_prefix_t *prefix);
op_patricia_node_t *op_patricia_search_best2(op_patricia_tree_t *patricia,
					     op_prefix_t *prefix, int inclusive);
op_patricia_node_t *op_patricia_lookup(op_patricia_tree_t *patricia, op_prefix_t *prefix);

void op_patricia_remove(op_patricia_tree_t *patricia, op_patricia_node_t *node);
op_patricia_tree_t *op_new_patricia(int maxbits);
void op_clear_patricia(op_patricia_tree_t *patricia, void (*func) (void *));
void op_destroy_patricia(op_patricia_tree_t *patricia, void (*func) (void *));
void op_patricia_process(op_patricia_tree_t *patricia, void (*func) (op_prefix_t *, void *));
void op_init_patricia(void);


#if 0
op_prefix_t *ascii2prefix(int family, char *string);
#endif
op_patricia_node_t *make_and_lookup(op_patricia_tree_t *tree, const char *string);
op_patricia_node_t *make_and_lookup_ip(op_patricia_tree_t *tree, struct sockaddr *, int bitlen);


#define OP_PATRICIA_MAXBITS 128
#define OP_PATRICIA_NBIT(x)        (0x80 >> ((x) & 0x7f))
#define OP_PATRICIA_NBYTE(x)       ((x) >> 3)

#define OP_PATRICIA_DATA_GET(node, type) (type *)((node)->data)
#define OP_PATRICIA_DATA_SET(node, value) ((node)->data = (void *)(value))

#define OP_PATRICIA_WALK(Xhead, Xnode) \
    do { \
	op_patricia_node_t *Xstack[OP_PATRICIA_MAXBITS+1]; \
	op_patricia_node_t **Xsp = Xstack; \
	op_patricia_node_t *Xrn = (Xhead); \
	while ((Xnode = Xrn)) { \
	    if (Xnode->prefix)

#define OP_PATRICIA_WALK_ALL(Xhead, Xnode) \
do { \
	op_patricia_node_t *Xstack[OP_PATRICIA_MAXBITS+1]; \
	op_patricia_node_t **Xsp = Xstack; \
	op_patricia_node_t *Xrn = (Xhead); \
	while ((Xnode = Xrn)) { \
	    if (1)

#define OP_PATRICIA_WALK_BREAK { \
	    if (Xsp != Xstack) { \
		Xrn = *(--Xsp); \
	     } else { \
		Xrn = (op_patricia_node_t *) 0; \
	    } \
	    continue; }

#define OP_PATRICIA_WALK_END \
	    if (Xrn->l) { \
		if (Xrn->r) { \
		    *Xsp++ = Xrn->r; \
		} \
		Xrn = Xrn->l; \
	    } else if (Xrn->r) { \
		Xrn = Xrn->r; \
	    } else if (Xsp != Xstack) { \
		Xrn = *(--Xsp); \
	    } else { \
		Xrn = (op_patricia_node_t *) 0; \
	    } \
	} \
    } while (0)

#endif /* LIBOP_PATRICIA_H */
