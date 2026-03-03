/*
 * ophion: an advanced internet relay chat daemon.
 * hook.c: Event hook dispatch system.
 *
 * Hooks are identified by a slot in a dynamically-grown array. Each slot
 * holds a name and a priority-ordered list of registered handler functions.
 * Slots persist across module reloads so that hooks registered in any order
 * continue to work correctly.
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
#include "hook.h"
#include "match.h"

hook *hooks;

#define HOOK_INCREMENT 1000

struct hook_entry
{
	op_dlink_node node;
	hookfn fn;
	enum hook_priority priority;
};

int num_hooks = 0;
int last_hook = 0;
int max_hooks = HOOK_INCREMENT;

int h_burst_client;
int h_burst_channel;
int h_burst_finished;
int h_server_introduced;
int h_server_eob;
int h_client_exit;
int h_after_client_exit;
int h_umode_changed;
int h_new_local_user;
int h_new_remote_user;
int h_introduce_client;
int h_can_kick;
int h_privmsg_user;
int h_privmsg_channel;
int h_conf_read_start;
int h_conf_read_end;
int h_outbound_msgbuf;
int h_rehash;
int h_operspy;
int h_operwall;
int h_tagmsg_channel;
int h_account_login;
int h_channel_modes_set;

void
init_hook(void)
{
	hooks = op_malloc(sizeof(hook) * HOOK_INCREMENT);

	h_burst_client        = register_hook("burst_client");
	h_burst_channel       = register_hook("burst_channel");
	h_burst_finished      = register_hook("burst_finished");
	h_server_introduced   = register_hook("server_introduced");
	h_server_eob          = register_hook("server_eob");
	h_client_exit         = register_hook("client_exit");
	h_after_client_exit   = register_hook("after_client_exit");
	h_umode_changed       = register_hook("umode_changed");
	h_new_local_user      = register_hook("new_local_user");
	h_new_remote_user     = register_hook("new_remote_user");
	h_introduce_client    = register_hook("introduce_client");
	h_can_kick            = register_hook("can_kick");
	h_privmsg_user        = register_hook("privmsg_user");
	h_privmsg_channel     = register_hook("privmsg_channel");
	h_conf_read_start     = register_hook("conf_read_start");
	h_conf_read_end       = register_hook("conf_read_end");
	h_outbound_msgbuf     = register_hook("outbound_msgbuf");
	h_rehash              = register_hook("rehash");
	h_operspy             = register_hook("operspy");
	h_operwall            = register_hook("operwall");
	h_tagmsg_channel      = register_hook("tagmsg_channel");
	h_account_login       = register_hook("account_login");
	h_channel_modes_set   = register_hook("channel_modes_set");
}

static void
grow_hooktable(void)
{
	hook *newhooks = op_malloc(sizeof(hook) * (max_hooks + HOOK_INCREMENT));
	memcpy(newhooks, hooks, sizeof(hook) * num_hooks);
	op_free(hooks);
	hooks = newhooks;
	max_hooks += HOOK_INCREMENT;
}

static int
find_freehookslot(void)
{
	if((num_hooks + 1) > max_hooks)
		grow_hooktable();

	for(int i = 0; i < max_hooks; i++)
	{
		if(!hooks[i].name)
			return i;
	}

	return max_hooks - 1;
}

static int
find_hook(const char *name)
{
	for(int i = 0; i < max_hooks; i++)
	{
		if(!hooks[i].name)
			continue;

		if(!irccmp(hooks[i].name, name))
			return i;
	}

	return -1;
}

int
register_hook(const char *name)
{
	int i = find_hook(name);

	if(i < 0)
	{
		i = find_freehookslot();
		hooks[i].name = op_strdup(name);
		num_hooks++;
	}

	return i;
}

void
add_hook(const char *name, hookfn fn)
{
	add_hook_prio(name, fn, HOOK_NORMAL);
}

void
add_hook_prio(const char *name, hookfn fn, enum hook_priority priority)
{
	int i = register_hook(name);
	struct hook_entry *entry = op_malloc(sizeof *entry);
	op_dlink_node *ptr;

	entry->fn = fn;
	entry->priority = priority;

	OP_DLINK_FOREACH(ptr, hooks[i].hooks.head)
	{
		struct hook_entry *o = ptr->data;
		if(entry->priority <= o->priority)
		{
			op_dlinkAddBefore(ptr, entry, &entry->node, &hooks[i].hooks);
			return;
		}
	}

	op_dlinkAddTail(entry, &entry->node, &hooks[i].hooks);
}

void
remove_hook(const char *name, hookfn fn)
{
	int i = find_hook(name);
	if(i < 0)
		return;

	op_dlink_node *ptr, *scratch;
	OP_DLINK_FOREACH_SAFE(ptr, scratch, hooks[i].hooks.head)
	{
		struct hook_entry *entry = ptr->data;
		if(entry->fn == fn)
		{
			op_dlinkDelete(ptr, &hooks[i].hooks);
			op_free(entry);
			return;
		}
	}
}

void
call_hook(int id, void *arg)
{
	op_dlink_node *ptr, *next;

	/* Use the safe variant so that a hook handler may call remove_hook()
	 * (e.g. via module unload) without invalidating the iterator. */
	OP_DLINK_FOREACH_SAFE(ptr, next, hooks[id].hooks.head)
	{
		struct hook_entry *entry = ptr->data;
		entry->fn(arg);
	}
}
