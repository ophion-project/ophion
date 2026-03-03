/*
 * ophion: an advanced internet relay chat daemon.
 * snomask.h: Server-notice mask interface.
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

#ifndef SNOMASK_H
#define SNOMASK_H

#include "client.h"

#define SNO_ADD		1
#define SNO_DEL		2

#define SNO_CCONNEXT	0x00000001
#define SNO_BOTS	0x00000002
#define SNO_CCONN	0x00000004
#define SNO_DEBUG	0x00000008
#define SNO_FULL	0x00000010
#define SNO_SKILL	0x00000020
#define SNO_NCHANGE	0x00000040
#define SNO_REJ		0x00000080
#define SNO_GENERAL	0x00000100
#define SNO_UNAUTH	0x00000200
#define SNO_EXTERNAL	0x00000400
#define SNO_SPY		0x00000800
#define SNO_OPERSPY	0x00001000

char *construct_snobuf(unsigned int val);
unsigned int parse_snobuf_to_mask(unsigned int val, const char *sno);
unsigned int find_snomask_slot(void);

extern int snomask_modes[];

#endif
