/* modules/m_modules.c - module for module loading
 * Copyright (c) 2016 Elizabeth Myers <elizabeth@interlinked.me>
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

#include "stdinc.h"
#include "client.h"
#include "parse.h"
#include "msg.h"
#include "modules.h"
#include "s_newconf.h"
#include "s_conf.h"
#include "s_serv.h"
#include "hash.h"
#include "ircd.h"
#include "match.h"
#include "numeric.h"
#include "send.h"
#include "packet.h"
#include "logger.h"

static const char modules_desc[] = "Provides module management commands";

static void mo_modload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_modlist(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_modreload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_modunload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_modrestart(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static void me_modload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_modlist(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_modreload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_modunload(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_modrestart(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static void do_modload(struct Client *, const char *);
static void do_modunload(struct Client *, const char *);
static void do_modreload(struct Client *, const char *);
static void do_modlist(struct Client *, const char *);
static void do_modrestart(struct Client *);

extern void modules_do_reload(void *);
extern void modules_do_restart(void *);

struct Message modload_msgtab = {
	"MODLOAD", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_modload, 2}, {mo_modload, 2}}
};

struct Message modunload_msgtab = {
	"MODUNLOAD", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_modunload, 2}, {mo_modunload, 2}}
};

struct Message modreload_msgtab = {
	"MODRELOAD", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_modreload, 2}, {mo_modreload, 2}}
};

struct Message modlist_msgtab = {
	"MODLIST", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_modlist, 0}, {mo_modlist, 0}}
};

struct Message modrestart_msgtab = {
	"MODRESTART", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_modrestart, 0}, {mo_modrestart, 0}}
};

mapi_clist_av1 modules_clist[] = { &modload_msgtab, &modunload_msgtab, &modreload_msgtab, &modlist_msgtab, &modrestart_msgtab, NULL };

DECLARE_MODULE_AV2(modules, NULL, NULL, modules_clist, NULL, NULL, NULL, NULL, modules_desc);

/*
 * Verify that the requesting oper has admin privileges.  Returns true if the
 * caller should abort (i.e. the check failed and an error was already sent).
 */
static bool
require_admin(struct Client *source_p)
{
	if (!IsOperAdmin(source_p)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "admin");
		return true;
	}
	return false;
}

/*
 * Verify that the remote oper has a shared block permitting module operations
 * on this server.  Returns true if the caller should abort.
 */
static bool
require_shared_module(struct Client *source_p)
{
	if (!find_shared_conf(source_p->username, source_p->host,
	                      source_p->servptr->name, SHARED_MODULE)) {
		sendto_one_notice(source_p, ":*** You do not have an appropriate shared block "
		                  "to load modules on this server.");
		return true;
	}
	return false;
}

/* MODLOAD — load a module (oper-originated) */
static void
mo_modload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
           int parc, const char **parv)
{
	if (require_admin(source_p))
		return;

	if (parc > 2) {
		sendto_match_servs(source_p, parv[2], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s MODLOAD %s", parv[2], parv[1]);
		if (match(parv[2], me.name) == 0)
			return;
	}

	do_modload(source_p, parv[1]);
}

/* MODLOAD — load a module (server-originated via ENCAP) */
static void
me_modload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
           int parc, const char **parv)
{
	if (require_shared_module(source_p))
		return;

	do_modload(source_p, parv[1]);
}

/* MODUNLOAD — unload a module (oper-originated) */
static void
mo_modunload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
             int parc, const char **parv)
{
	if (require_admin(source_p))
		return;

	if (parc > 2) {
		sendto_match_servs(source_p, parv[2], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s MODUNLOAD %s", parv[2], parv[1]);
		if (match(parv[2], me.name) == 0)
			return;
	}

	do_modunload(source_p, parv[1]);
}

/* MODUNLOAD — unload a module (server-originated via ENCAP) */
static void
me_modunload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
             int parc, const char **parv)
{
	if (require_shared_module(source_p))
		return;

	do_modunload(source_p, parv[1]);
}

/* MODRELOAD — reload a module (oper-originated) */
static void
mo_modreload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
             int parc, const char **parv)
{
	if (require_admin(source_p))
		return;

	if (parc > 2) {
		sendto_match_servs(source_p, parv[2], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s MODRELOAD %s", parv[2], parv[1]);
		if (match(parv[2], me.name) == 0)
			return;
	}

	do_modreload(source_p, parv[1]);
}

/* MODRELOAD — reload a module (server-originated via ENCAP) */
static void
me_modreload(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
             int parc, const char **parv)
{
	if (require_shared_module(source_p))
		return;

	do_modreload(source_p, parv[1]);
}

/* MODLIST — list loaded modules (oper-originated) */
static void
mo_modlist(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
           int parc, const char **parv)
{
	if (require_admin(source_p))
		return;

	if (parc > 2) {
		sendto_match_servs(source_p, parv[2], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s MODLIST %s", parv[2], parv[1]);
		if (match(parv[2], me.name) == 0)
			return;
	}

	do_modlist(source_p, parc > 1 ? parv[1] : 0);
}

/* MODLIST — list loaded modules (server-originated via ENCAP) */
static void
me_modlist(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
           int parc, const char **parv)
{
	if (require_shared_module(source_p))
		return;

	do_modlist(source_p, parv[1]);
}

/* MODRESTART — reload all modules (oper-originated) */
static void
mo_modrestart(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
              int parc, const char **parv)
{
	if (require_admin(source_p))
		return;

	if (parc > 1) {
		sendto_match_servs(source_p, parv[1], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s MODRESTART", parv[1]);
		if (match(parv[1], me.name) == 0)
			return;
	}

	do_modrestart(source_p);
}

/* MODRESTART — reload all modules (server-originated via ENCAP) */
static void
me_modrestart(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
              int parc, const char **parv)
{
	if (require_shared_module(source_p))
		return;

	do_modrestart(source_p);
}

/* --- implementation helpers -------------------------------------------- */

static void
do_modload(struct Client *source_p, const char *module)
{
	char *m_bn = op_basename(module);

	if (findmodule_byname(m_bn) != NULL) {
		sendto_one_notice(source_p, ":Module %s is already loaded", m_bn);
		op_free(m_bn);
		return;
	}

	mod_remember_clicaps();

	int origin = (strcmp(module, m_bn) == 0) ? MAPI_ORIGIN_CORE : MAPI_ORIGIN_EXTENSION;
	load_one_module(module, origin, false);

	mod_notify_clicaps();

	op_free(m_bn);
}

static void
do_modunload(struct Client *source_p, const char *module)
{
	char *m_bn = op_basename(module);
	struct module *mod = findmodule_byname(m_bn);

	if (mod == NULL) {
		sendto_one_notice(source_p, ":Module %s is not loaded", m_bn);
		op_free(m_bn);
		return;
	}

	if (mod->core) {
		sendto_one_notice(source_p,
		                  ":Module %s is a core module and may not be unloaded", m_bn);
		op_free(m_bn);
		return;
	}

	mod_remember_clicaps();

	if (unload_one_module(m_bn, true) == false)
		sendto_one_notice(source_p, ":Module %s is not loaded", m_bn);

	mod_notify_clicaps();

	op_free(m_bn);
}

static void
do_modreload(struct Client *source_p, const char *module)
{
	if (strlen(module) >= BUFSIZE) {
		sendto_one_notice(source_p, ":Module name too long");
		return;
	}
	struct modreload *info = op_malloc(sizeof *info);
	op_strlcpy(info->module, module, sizeof(info->module));
	op_strlcpy(info->id, source_p->id, sizeof(info->id));
	op_event_addonce("modules_do_reload", modules_do_reload, info, 1);
}

static void
do_modrestart(struct Client *source_p)
{
	sendto_one_notice(source_p, ":Reloading all modules");

	/*
	 * Defer the restart to the event loop.  A remote MODRESTART arrives
	 * via ms_encap, which lives in m_encap.so.  That module—and this one—
	 * would be reloaded while still on the call stack if we acted
	 * synchronously, which would be catastrophic if either were mapped to
	 * a new address after the reload.
	 */
	op_event_addonce("modules_do_restart", modules_do_restart, NULL, 1);
}

static void
do_modlist(struct Client *source_p, const char *pattern)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, module_list.head) {
		struct module *mod = ptr->data;
		const char *origin;

		switch (mod->origin) {
		case MAPI_ORIGIN_EXTENSION:
			origin = "extension";
			break;
		case MAPI_ORIGIN_CORE:
			origin = "builtin";
			break;
		default:
			origin = "unknown";
			break;
		}

		if (pattern) {
			if (!match(pattern, mod->name))
				continue;
		}

		sendto_one(source_p, form_str(RPL_MODLIST),
		           me.name, source_p->name, mod->name,
		           (unsigned long)(uintptr_t)mod->address, origin,
		           mod->core ? " (core)" : "", mod->version, mod->description);
	}

	sendto_one(source_p, form_str(RPL_ENDOFMODLIST), me.name, source_p->name);
}
