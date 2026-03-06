/*
 *  libop: ophion support library.
 *  op_balloc.h: Block allocator.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2025 ophion development team
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 *  USA
 *
 */

#ifndef LIBOP_LIB_H
# error "Do not include op_balloc.h directly; include op_lib.h"
#endif

#ifndef LIBOP_BALLOC_H
#define LIBOP_BALLOC_H


struct op_bh;
typedef struct op_bh op_bh;
typedef void op_bh_usage_cb (size_t bused, size_t bfree, size_t bmemusage, size_t heapalloc,
			     const char *desc, void *data);


void op_bh_free(op_bh *, void *);
void *op_bh_alloc(op_bh *);

op_bh *op_bh_create(size_t elemsize, int elemsperblock, const char *desc);
int op_bh_destroy(op_bh *bh);
void op_init_bh(void);
void op_bh_usage(op_bh *bh, size_t *bused, size_t *bfree, size_t *bmemusage, const char **desc);
void op_bh_usage_all(op_bh_usage_cb *cb, void *data);
void op_bh_total_usage(size_t *total_alloc, size_t *total_used);

#endif /* LIBOP_BALLOC_H */
