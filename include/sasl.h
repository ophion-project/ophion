/*
 * ophion: an advanced internet relay chat daemon.
 * sasl.h: SASL authentication mechanism interface.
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

#ifndef OPHION_SASL_H
#define OPHION_SASL_H

#include "stdinc.h"
#include "client.h"

enum sasl_mechanism_result {
	SASL_MRESULT_ERROR = 1,
	SASL_MRESULT_FAILURE = 2,
	SASL_MRESULT_CONTINUE = 3,
	SASL_MRESULT_SUCCESS = 4
};

#define SASL_MECHANISM_MAXLEN	60U
#define SASL_DECBUF_LEN		4096U
#define SASL_MAXPACKET_B64	400U

struct sasl_mechanism;

struct sasl_session {
	op_dlink_node node;
	struct Client *client;

	const struct sasl_mechanism *mech;
	void *mechdata;

	char *buf;
	char authcid[NICKLEN + 1];
	char authzid[NICKLEN + 1];

	bool continuing;
};

struct sasl_input_buf {
	const void *buf;
	const size_t len;
};

struct sasl_output_buf {
	void *buf;
	size_t len;
};

struct sasl_mechanism {
	char name[SASL_MECHANISM_MAXLEN];
	enum sasl_mechanism_result (*start_fn)(struct sasl_session *sess, struct sasl_output_buf *outbuf);
	enum sasl_mechanism_result (*step_fn)(struct sasl_session *sess, const struct sasl_input_buf *inbuf, struct sasl_output_buf *outbuf);
	void (*finish_fn)(struct sasl_session *sess);
	bool password_based;
};

struct sasl_hook_data {
	struct Client *client;
	const char *name;
	struct sasl_mechanism *mech;
};

#endif
