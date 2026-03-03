/*
 * ophion: an advanced internet relay chat daemon.
 * substitution.h: Variable substitution interface.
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

#ifndef SUBSTITUTION_H
#define SUBSTITUTION_H

extern void substitution_append_var(op_dlink_list *varlist, const char *name, const char *value);
extern void substitution_free(op_dlink_list *varlist);
extern char *substitution_parse(const char *fmt, op_dlink_list *varlist);

#endif
