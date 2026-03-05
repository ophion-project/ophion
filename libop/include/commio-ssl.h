/*
 *  libop: ophion support library.
 *  commio-ssl.h: A header for the ssl code
 *
 *  Copyright (C) 2008 ircd-ratbox development team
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

#ifndef _COMMIO_SSL_H
#define _COMMIO_SSL_H

#include <stdbool.h>

int op_setup_ssl_server(const char *cert, const char *keyfile, const char *dhfile, const char *cipher_list, bool verify);
int op_init_ssl(void);

int op_ssl_listen(op_fde_t *F, int backlog, int defer_accept);
int op_init_prng(const char *path, prng_seed_t seed_type);

int op_get_random(void *buf, size_t length);
const char *op_get_ssl_strerror(op_fde_t *F);
void op_ssl_start_accepted(op_fde_t *new_F, ACCB * cb, void *data, int timeout);
void op_ssl_start_connected(op_fde_t *F, CNCB * callback, void *data, int timeout);
void op_connect_tcp_ssl(op_fde_t *F, struct sockaddr *dest, struct sockaddr *clocal,
			CNCB * callback, void *data, int timeout,
			const char *sni_hostname);
void op_ssl_accept_setup(op_fde_t *F, op_fde_t *new_F, struct sockaddr *st, int addrlen);
void op_ssl_shutdown(op_fde_t *F);
ssize_t op_ssl_read(op_fde_t *F, void *buf, size_t count);
ssize_t op_ssl_write(op_fde_t *F, const void *buf, size_t count);
void op_get_ssl_info(char *buf, size_t length);

#endif
