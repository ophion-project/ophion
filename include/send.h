/*
 * ophion: next-generation ircd.
 * send.h: Declarations for message-sending functions.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2004 ircd-ratbox development team
 * Copyright (C) 2025      ophion development team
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifndef INCLUDED_send_h
#define INCLUDED_send_h

#include "op_lib.h"
#include "ircd_defs.h"

struct Client;
struct Channel;
struct monitor;

/* -------------------------------------------------------------------------
 * Globals
 * ---------------------------------------------------------------------- */

/* Anti-echo serial, also used in s_serv.c for server bursts. */
extern unsigned long current_serial;

/* Set to a non-NULL oper pointer while a remote rehash is in progress. */
extern struct Client *remote_rehash_oper_p;

/* IRCv3 labeled-response: set by parse.c before dispatch, cleared after.
 * Defined in parse.c; also declared in parse.h. */
extern const char    *g_labeled_response_label;
extern struct Client *g_labeled_response_client;
extern bool           g_labeled_response_used;

/* -------------------------------------------------------------------------
 * Queue management
 * ---------------------------------------------------------------------- */

extern void send_queued(struct Client *to);
extern void send_pop_queue(struct Client *to);

/* -------------------------------------------------------------------------
 * One-to-one sends
 * ---------------------------------------------------------------------- */

extern void sendto_one(struct Client *target_p, const char *pattern, ...) AFP(2, 3);
extern void sendto_one_notice(struct Client *target_p, const char *pattern, ...) AFP(2, 3);
extern void sendto_one_prefix(struct Client *target_p, struct Client *source_p,
			      const char *command, const char *pattern, ...) AFP(4, 5);
extern void sendto_one_numeric(struct Client *target_p,
			       int numeric, const char *pattern, ...) AFP(3, 4);

/* -------------------------------------------------------------------------
 * Server fanout
 * ---------------------------------------------------------------------- */

extern void sendto_server(struct Client *one, struct Channel *chptr,
			  unsigned long caps, unsigned long nocaps,
			  const char *format, ...) AFP(5, 6);

/* -------------------------------------------------------------------------
 * Channel sends
 * ---------------------------------------------------------------------- */

extern void sendto_channel_flags(struct Client *one, int type,
				 struct Client *source_p, struct Channel *chptr,
				 const char *pattern, ...) AFP(5, 6);
extern void sendto_channel_opmod(struct Client *one, struct Client *source_p,
				 struct Channel *chptr, const char *command,
				 const char *text);

extern void sendto_channel_local(struct Client *source_p, int type,
				 struct Channel *chptr,
				 const char *pattern, ...) AFP(4, 5);
extern void sendto_channel_local_priv(struct Client *source_p, int type,
				      const char *priv, struct Channel *chptr,
				      const char *pattern, ...) AFP(5, 6);
extern void sendto_channel_local_butone(struct Client *one, int type,
					struct Channel *chptr,
					const char *pattern, ...) AFP(4, 5);

extern void sendto_channel_local_with_capability(struct Client *source_p, int type,
						 int caps, int negcaps,
						 struct Channel *chptr,
						 const char *pattern, ...) AFP(6, 7);
extern void sendto_channel_local_with_capability_butone(struct Client *one, int type,
							int caps, int negcaps,
							struct Channel *chptr,
							const char *pattern, ...) AFP(6, 7);

/* -------------------------------------------------------------------------
 * Common-channel sends
 * ---------------------------------------------------------------------- */

extern void sendto_common_channels_local(struct Client *user, int cap, int negcap,
					 const char *pattern, ...) AFP(4, 5);
extern void sendto_common_channels_local_butone(struct Client *user, int cap, int negcap,
						const char *pattern, ...) AFP(4, 5);

/* -------------------------------------------------------------------------
 * Mask-based sends
 * ---------------------------------------------------------------------- */

extern void sendto_match_butone(struct Client *one, struct Client *source_p,
				const char *mask, int what,
				const char *pattern, ...) AFP(5, 6);
extern void sendto_match_servs(struct Client *source_p, const char *mask,
			       int cap, int nocap,
			       const char *pattern, ...) AFP(5, 6);
extern void sendto_local_clients_with_capability(int cap,
						 const char *pattern, ...) AFP(2, 3);

/* -------------------------------------------------------------------------
 * Monitor, anywhere, oper notices, wallops
 * ---------------------------------------------------------------------- */

extern void sendto_monitor(struct Client *source_p, struct monitor *monptr,
			   const char *pattern, ...) AFP(3, 4);

extern void sendto_anywhere(struct Client *target_p, struct Client *source_p,
			    const char *command,
			    const char *pattern, ...) AFP(4, 5);
extern void sendto_anywhere_echo(struct Client *target_p, struct Client *source_p,
				 const char *command,
				 const char *pattern, ...) AFP(4, 5);

extern void sendto_realops_snomask(int flags, int level,
				   const char *pattern, ...) AFP(3, 4);
extern void sendto_realops_snomask_from(int flags, int level,
					struct Client *source_p,
					const char *pattern, ...) AFP(4, 5);

extern void sendto_wallops_flags(int flags, struct Client *source_p,
				 const char *pattern, ...) AFP(3, 4);

/* -------------------------------------------------------------------------
 * Kill distribution
 * ---------------------------------------------------------------------- */

extern void kill_client(struct Client *target_p, struct Client *diedie,
			const char *pattern, ...) AFP(3, 4);
extern void kill_client_serv_butone(struct Client *one, struct Client *target_p,
				    const char *pattern, ...) AFP(3, 4);

/* -------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------- */

#define L_ALL		0
#define L_OPER		1
#define L_ADMIN		2
#define L_NETWIDE	256	/* OR with L_ALL or L_OPER for network-wide notice */

#define NOCAPS		0	/* no capability requirement */

/* Target types for sendto_match_butone */
#define MATCH_SERVER	1
#define MATCH_HOST	2

#endif /* INCLUDED_send_h */
