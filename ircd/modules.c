/*
 *  ophion: an advanced internet relay chat daemon.
 *  modules.c: Module loader.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2024 ophion development team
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
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 */

#include "stdinc.h"
#include "modules.h"
#include "logger.h"
#include "ircd.h"
#include "client.h"
#include "send.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "numeric.h"
#include "parse.h"
#include "ircd_defs.h"
#include "match.h"
#include "s_serv.h"
#include "capability.h"
#include "hash.h"

#ifdef _WIN32
# include <windows.h>
/* Map POSIX dl* names to Windows equivalents so the rest of this file is
 * portable without ifdefs at every call site.                             */
static void *_win32_dlopen(const char *path)
{
	return (void *)LoadLibraryA(path);
}
static void *_win32_dlsym(void *handle, const char *sym)
{
	return (void *)(uintptr_t)GetProcAddress((HMODULE)handle, sym);
}
static int _win32_dlclose(void *handle)
{
	return FreeLibrary((HMODULE)handle) ? 0 : -1;
}
static const char *_win32_dlerror(void)
{
	static char buf[256];
	DWORD err = GetLastError();
	FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
	               NULL, err, 0, buf, sizeof(buf), NULL);
	return buf;
}
# define dlopen(path, flags)  _win32_dlopen(path)
# define dlsym(handle, sym)   _win32_dlsym(handle, sym)
# define dlclose(handle)      _win32_dlclose(handle)
# define dlerror()            _win32_dlerror()
# define RTLD_LOCAL  0
# define RTLD_NOW    0
#else
# include <dlfcn.h>
#endif
#include "pymod.h"

#ifndef LT_MODULE_EXT
# ifdef _WIN32
#  define LT_MODULE_EXT ".dll"
# else
#  define LT_MODULE_EXT ".so"
# endif
#endif

op_dlink_list module_list;
op_dlink_list mod_paths;

static const char *core_module_table[] = {
	"m_ban"     LT_MODULE_EXT,
	"m_die"     LT_MODULE_EXT,
	"m_error"   LT_MODULE_EXT,
	"m_join"    LT_MODULE_EXT,
	"m_kick"    LT_MODULE_EXT,
	"m_kill"    LT_MODULE_EXT,
	"m_message" LT_MODULE_EXT,
	"m_mode"    LT_MODULE_EXT,
	"m_modules" LT_MODULE_EXT,
	"m_nick"    LT_MODULE_EXT,
	"m_part"    LT_MODULE_EXT,
	"m_quit"    LT_MODULE_EXT,
	"m_server"  LT_MODULE_EXT,
	"m_squit"   LT_MODULE_EXT,
	NULL
};

#define MOD_WARN_DELTA (90 * 86400)	/* time in seconds, 86400 seconds in a day */

void
init_modules(void)
{
	/* Add the default paths we look in to the module system --nenolod */
	mod_add_path(ircd_paths[IRCD_PATH_MODULES]);
	mod_add_path(ircd_paths[IRCD_PATH_AUTOLOAD_MODULES]);

	/* Initialise the embedded Python interpreter if built with Python support. */
	pymod_init();
}

static unsigned int prev_caps;

void
mod_remember_clicaps(void)
{
	prev_caps = capability_index_mask(cli_capindex);
}

void
mod_notify_clicaps(void)
{
	unsigned int cur_caps = capability_index_mask(cli_capindex);
	unsigned int del = prev_caps & ~cur_caps;
	unsigned int new_caps = cur_caps & ~prev_caps;

	if (!del && !new_caps)
		return;

	/*
	 * capability_index_list() returns a pointer to a static buffer, so we
	 * must snapshot both lists before entering the per-client send loop.
	 */
	char del_list[BUFSIZE] = "";
	char new_list[BUFSIZE] = "";

	if (del)
		op_strlcpy(del_list, capability_index_list(cli_capindex, del), sizeof(del_list));
	if (new_caps)
		op_strlcpy(new_list, capability_index_list(cli_capindex, new_caps), sizeof(new_list));

	/*
	 * Per IRCv3 cap-notify spec, CAP NEW/DEL MUST be sent with the
	 * client's registered nick, not the wildcard "*".  Unregistered
	 * clients (still in the handshake phase) have not yet chosen a nick,
	 * so we fall back to "*" only for them.
	 */
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, lclient_list.head)
	{
		struct Client *target_p = ptr->data;

		if (IsAnyDead(target_p) || !IsCapable(target_p, CLICAP_CAP_NOTIFY))
			continue;

		const char *nick = (!EmptyString(target_p->name)) ? target_p->name : "*";

		if (del)
			sendto_one(target_p, ":%s CAP %s DEL :%s",
				   me.name, nick, del_list);
		if (new_caps)
			sendto_one(target_p, ":%s CAP %s NEW :%s",
				   me.name, nick, new_list);
	}
}

/* mod_find_path()
 *
 * input	- path
 * output	- none
 * side effects - returns a module path from path
 */
static char *
mod_find_path(const char *path)
{
	op_dlink_node *ptr;
	char *mpath;

	OP_DLINK_FOREACH(ptr, mod_paths.head)
	{
		mpath = ptr->data;

		if(!strcmp(path, mpath))
			return mpath;
	}

	return NULL;
}

/* mod_add_path
 *
 * input	- path
 * ouput	-
 * side effects - adds path to list
 */
void
mod_add_path(const char *path)
{
	char *pathst;

	if(mod_find_path(path))
		return;

	pathst = op_strdup(path);
	op_dlinkAddAlloc(pathst, &mod_paths);
}

/* mod_clear_paths()
 *
 * input	-
 * output	-
 * side effects - clear the lists of paths
 */
void
mod_clear_paths(void)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, mod_paths.head)
	{
		op_free(ptr->data);
		op_free_dlink_node(ptr);
	}

	memset(&mod_paths, 0, sizeof(mod_paths));
}

/* findmodule_byname
 *
 * input        - module to load
 * output       - index of module on success, -1 on failure
 * side effects - none
 */
struct module *
findmodule_byname(const char *name)
{
	op_dlink_node *ptr;
	char name_ext[PATH_MAX + 1];

	op_strlcpy(name_ext, name, sizeof name_ext);
	op_strlcat(name_ext, LT_MODULE_EXT, sizeof name_ext);

	/* If the caller passed "foo.py", also prepare a stripped version "foo"
	 * so that /MODUNLOAD m_news.py finds the module registered as "m_news". */
	char name_nopy[PATH_MAX + 1];
	op_strlcpy(name_nopy, name, sizeof name_nopy);
	size_t nlen = strlen(name_nopy);
	if (nlen > 3 && strcmp(name_nopy + nlen - 3, ".py") == 0)
		name_nopy[nlen - 3] = '\0';
	else
		name_nopy[0] = '\0';   /* not a .py name — skip this check */

	OP_DLINK_FOREACH(ptr, module_list.head)
	{
		struct module *mod = ptr->data;

		if(!irccmp(mod->name, name))
			return mod;

		if(!irccmp(mod->name, name_ext))
			return mod;

		if(name_nopy[0] && !irccmp(mod->name, name_nopy))
			return mod;
	}

	return NULL;
}

/* load_all_modules()
 *
 * input        -
 * output       -
 * side effects -
 */
void
load_all_modules(bool warn)
{
	char module_fq_name[PATH_MAX + 1];

#ifdef _WIN32
	/* Native Windows: use FindFirstFile / FindNextFile. */
	{
		WIN32_FIND_DATAA fd;
		HANDLE hFind;
		char pattern[PATH_MAX + 1];

		/* Build wildcard pattern: "<autoload_path>\*.dll" */
		snprintf(pattern, sizeof(pattern), "%s\\*%s",
		         ircd_paths[IRCD_PATH_AUTOLOAD_MODULES], LT_MODULE_EXT);

		hFind = FindFirstFileA(pattern, &fd);
		if(hFind == INVALID_HANDLE_VALUE)
		{
			ilog(L_MAIN, "Could not load modules from %s: error %lu",
			     ircd_paths[IRCD_PATH_AUTOLOAD_MODULES], (unsigned long)GetLastError());
		}
		else
		{
			do
			{
				/* FindFirstFile already filtered by *LT_MODULE_EXT; no need
				 * to recheck the extension here. */
				snprintf(module_fq_name, sizeof(module_fq_name), "%s\\%s",
				         ircd_paths[IRCD_PATH_AUTOLOAD_MODULES], fd.cFileName);
				(void) load_a_module(module_fq_name, warn, MAPI_ORIGIN_CORE, false);
			}
			while(FindNextFileA(hFind, &fd));
			FindClose(hFind);
		}

		/* Python modules: "<python_modules_path>\*.py" */
		snprintf(pattern, sizeof(pattern), "%s\\*.py",
		         ircd_paths[IRCD_PATH_PYTHON_MODULES]);
		hFind = FindFirstFileA(pattern, &fd);
		if(hFind != INVALID_HANDLE_VALUE)
		{
			do
			{
				/* FindFirstFile already filtered by *.py; no extension recheck needed. */
				snprintf(module_fq_name, sizeof(module_fq_name), "%s\\%s",
				         ircd_paths[IRCD_PATH_PYTHON_MODULES], fd.cFileName);
				(void) load_a_module(module_fq_name, warn, MAPI_ORIGIN_PYTHON, false);
			}
			while(FindNextFileA(hFind, &fd));
			FindClose(hFind);
		}
	}
#else
	/* POSIX: opendir / readdir / closedir */
	{
		DIR *system_module_dir = NULL;
		struct dirent *ldirent = NULL;
		size_t module_ext_len = strlen(LT_MODULE_EXT);

		system_module_dir = opendir(ircd_paths[IRCD_PATH_AUTOLOAD_MODULES]);

		if(system_module_dir == NULL)
		{
			ilog(L_MAIN, "Could not load modules from %s: %s",
			     ircd_paths[IRCD_PATH_AUTOLOAD_MODULES], strerror(errno));
			return;
		}

		while ((ldirent = readdir(system_module_dir)) != NULL)
		{
			size_t len = strlen(ldirent->d_name);

			if(len > module_ext_len &&
			   op_strncasecmp(ldirent->d_name + (len - module_ext_len),
			                  LT_MODULE_EXT, module_ext_len) == 0)
			{
				(void) snprintf(module_fq_name, sizeof(module_fq_name), "%s%c%s",
				                ircd_paths[IRCD_PATH_AUTOLOAD_MODULES],
				                OP_PATH_SEPARATOR, ldirent->d_name);
				(void) load_a_module(module_fq_name, warn, MAPI_ORIGIN_CORE, false);
			}
		}
		(void) closedir(system_module_dir);

		/* Also load Python modules from the python_modules/ directory. */
		DIR *pymod_dir = opendir(ircd_paths[IRCD_PATH_PYTHON_MODULES]);
		if(pymod_dir != NULL)
		{
			while ((ldirent = readdir(pymod_dir)) != NULL)
			{
				size_t len = strlen(ldirent->d_name);
				if(len > 3 && strcmp(ldirent->d_name + (len - 3), ".py") == 0)
				{
					(void) snprintf(module_fq_name, sizeof(module_fq_name), "%s%c%s",
					                ircd_paths[IRCD_PATH_PYTHON_MODULES],
					                OP_PATH_SEPARATOR, ldirent->d_name);
					(void) load_a_module(module_fq_name, warn, MAPI_ORIGIN_PYTHON, false);
				}
			}
			(void) closedir(pymod_dir);
		}
	}
#endif /* _WIN32 */
}

/* load_core_modules()
 *
 * input        -
 * output       -
 * side effects - core modules are loaded, if any fail, kill ircd
 */
void
load_core_modules(bool warn)
{
	char module_name[PATH_MAX];
	int i;


	for (i = 0; core_module_table[i]; i++)
	{
		snprintf(module_name, sizeof(module_name), "%s%c%s", ircd_paths[IRCD_PATH_MODULES], OP_PATH_SEPARATOR,
			    core_module_table[i]);

		if(load_a_module(module_name, warn, MAPI_ORIGIN_CORE, true) == false)
		{
			ilog(L_MAIN,
			     "Error loading core module %s: terminating ircd",
			     core_module_table[i]);
			exit(EXIT_FAILURE);
		}
	}
}

/* load_one_module()
 *
 * input        -
 * output       -
 * side effects -
 */
bool
load_one_module(const char *path, int origin, bool coremodule)
{
	char modpath[PATH_MAX];
	op_dlink_node *pathst;

	if (server_state_foreground)
		inotice("loading module %s ...", path);

	if(coremodule)
		origin = MAPI_ORIGIN_CORE;

	/* Check for explicit .py path (absolute) or name ending in .py */
	{
		size_t plen = strlen(path);
		bool is_py = (plen > 3 && strcmp(path + plen - 3, ".py") == 0);

		if (is_py && path[0] == OP_PATH_SEPARATOR)
		{
			/* Absolute path to a .py file */
			struct stat statbuf;
			if (stat(path, &statbuf) == 0 && S_ISREG(statbuf.st_mode))
				return load_a_module(path, true, MAPI_ORIGIN_PYTHON, coremodule);
		}
		else if (is_py)
		{
			/* Bare name.py — search python_modules/ dir */
			snprintf(modpath, sizeof modpath, "%s%c%s",
			         ircd_paths[IRCD_PATH_PYTHON_MODULES], OP_PATH_SEPARATOR, path);
			struct stat statbuf;
			if (stat(modpath, &statbuf) == 0 && S_ISREG(statbuf.st_mode))
				return load_a_module(modpath, true, MAPI_ORIGIN_PYTHON, coremodule);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			                       "Cannot locate Python module %s", path);
			return false;
		}
	}

	OP_DLINK_FOREACH(pathst, mod_paths.head)
	{
		struct stat statbuf;
		const char *mpath = pathst->data;

		snprintf(modpath, sizeof(modpath), "%s%c%s%s", mpath, OP_PATH_SEPARATOR, path, LT_MODULE_EXT);
		if((strstr(modpath, "../") == NULL) && (strstr(modpath, "/..") == NULL) &&
		   (strstr(modpath, "..\\") == NULL) && (strstr(modpath, "\\..") == NULL))
		{
			if(stat(modpath, &statbuf) == 0 && S_ISREG(statbuf.st_mode))
			{
				/* Regular files only please */
				return load_a_module(modpath, true, origin, coremodule);
			}

		}
	}

	sendto_realops_snomask(SNO_GENERAL, L_ALL, "Cannot locate module %s", path);

	if (server_state_foreground)
		ierror("cannot locate module %s", path);

	return false;
}

static char unknown_ver[] = "<unknown>";
static char unknown_description[] = "<none>";

static void
mod_del_cmds(struct Message **list)
{
	struct Message **m;
	if(list == NULL)
		return;
	for(m = list; *m; ++m)
		mod_del_cmd(*m);
}

static void
mod_remove_hooks(mapi_hfn_list_av1 *list)
{
	mapi_hfn_list_av1 *m;
	if(list == NULL)
		return;
	for(m = list; m->hapi_name; ++m)
		remove_hook(m->hapi_name, m->fn);
}

/*
 * mod_orphan_caps - orphan all capabilities in a MAPI v2 cap list.
 * If modname is non-NULL, logs a warning for unknown cap_index values.
 */
static void
mod_orphan_caps(mapi_cap_list_av2 *list, const char *modname)
{
	mapi_cap_list_av2 *m;
	if(list == NULL)
		return;
	for(m = list; m->cap_name; ++m)
	{
		struct CapabilityIndex *idx;
		switch(m->cap_index)
		{
		case MAPI_CAP_CLIENT:	idx = cli_capindex;  break;
		case MAPI_CAP_SERVER:	idx = serv_capindex; break;
		default:
			if(modname)
			{
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
					"Unknown/unsupported CAP index found of type %d on capability %s when unloading %s",
					m->cap_index, m->cap_name, modname);
				ilog(L_MAIN,
					"Unknown/unsupported CAP index found of type %d on capability %s when unloading %s",
					m->cap_index, m->cap_name, modname);
			}
			continue;
		}
		capability_orphan(idx, m->cap_name);
	}
}

/* unload_one_module()
 *
 * inputs	- name of module to unload
 *		- true to say modules unloaded, false to not
 * output	- true if successful, false if error
 * side effects	- module is unloaded
 */
bool
unload_one_module(const char *name, bool warn)
{
	struct module *mod;

	if((mod = findmodule_byname(name)) == NULL)
		return false;

	/*
	 ** XXX - The type system in C does not allow direct conversion between
	 ** data and function pointers, but as it happens, most C compilers will
	 ** safely do this, however it is a theoretical overlow to cast as we
	 ** must do here.  I have library functions to take care of this, but
	 ** despite being more "correct" for the C language, this is more
	 ** practical.  Removing the abuse of the ability to cast ANY pointer
	 ** to and from an integer value here will break some compilers.
	 **          -jmallett
	 */
	/* Left the comment in but the code isn't here any more         -larne */
	switch (mod->mapi_version)
	{
	case 1:
		{
			struct mapi_mheader_av1 *mheader = mod->mapi_header;
			mod_del_cmds(mheader->mapi_command_list);
			mod_remove_hooks(mheader->mapi_hfn_list);
			if(mheader->mapi_unregister)
				mheader->mapi_unregister();
			break;
		}
	case 2:
		{
			struct mapi_mheader_av2 *mheader = mod->mapi_header;
			mod_del_cmds(mheader->mapi_command_list);
			mod_remove_hooks(mheader->mapi_hfn_list);
			if(mheader->mapi_unregister)
				mheader->mapi_unregister();
			mod_orphan_caps(mheader->mapi_cap_list, mod->name);
			break;
		}
	case 3:
		{
			/* Python module — delegate cleanup to pymod, skip dlclose.
			 * version and description were op_strdup()'d by pymod_load(). */
			pymod_unload(mod);
			op_free((void *)mod->version);
			op_free((void *)mod->description);
			mod->version = mod->description = NULL;
			goto skip_dlclose;
		}
	default:
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				     "Unknown/unsupported MAPI version %d when unloading %s!",
				     mod->mapi_version, mod->name);
		ilog(L_MAIN, "Unknown/unsupported MAPI version %d when unloading %s!",
		     mod->mapi_version, mod->name);
		break;
	}

	dlclose(mod->address);
skip_dlclose:;

	op_dlinkDelete(&mod->node, &module_list);
	op_free(mod->name);
	op_free(mod->path);
	op_free(mod);

	if(warn)
	{
		ilog(L_MAIN, "Module %s unloaded", name);
		sendto_realops_snomask(SNO_GENERAL, L_ALL, "Module %s unloaded", name);
	}

	return true;
}

/*
 * load_a_module()
 *
 * inputs	- path name of module, bool to notice, int of origin, bool if core
 * output	- false if error true if success
 * side effects - loads a module if successful
 */
bool
load_a_module(const char *path, bool warn, int origin, bool core)
{
	struct module *mod;
	void *tmpptr;
	char *mod_displayname, *c;
	const char *ver, *description = NULL;

	int *mapi_version;

	mod_displayname = op_basename(path);

	/* Trim off the ending for the display name if we have to */
	if((c = op_strcasestr(mod_displayname, LT_MODULE_EXT)) != NULL)
		*c = '\0';
	/* Also strip .py extension for Python modules */
	{
		size_t dlen = strlen(mod_displayname);
		if (dlen > 3 && strcmp(mod_displayname + dlen - 3, ".py") == 0)
			mod_displayname[dlen - 3] = '\0';
	}

	/* Skip modules that are already loaded (e.g. explicit loadmodule + autoload). */
	if(findmodule_byname(mod_displayname) != NULL)
	{
		op_free(mod_displayname);
		return true;
	}

	/* Route Python modules to the pymod bridge. */
	{
		size_t plen = strlen(path);
		if (plen > 3 && strcmp(path + plen - 3, ".py") == 0)
		{
			mod = op_calloc(1, sizeof(*mod));
			mod->name   = mod_displayname;
			mod->path   = op_strdup(path);
			mod->core   = core ? 1 : 0;
			mod->origin = origin;

			if (!pymod_load(path, mod))
			{
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
				                       "Error loading Python module %s",
				                       mod_displayname);
				ilog(L_MAIN, "Error loading Python module %s", mod_displayname);
				op_free(mod->name);
				op_free(mod->path);
				op_free(mod);
				return false;
			}

			op_dlinkAdd(mod, &mod->node, &module_list);

			if (warn)
			{
				ilog(L_MAIN, "Module %s [Python] loaded at %p",
				     mod_displayname, (void *)mod);
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
				                       "Module %s [Python] loaded",
				                       mod_displayname);
			}
			return true;
		}
	}

	/* RTLD_LOCAL: module symbols don't pollute the global namespace.
	 * RTLD_NOW:   resolve all symbols at load time so failures surface immediately.
	 * RTLD_DEEPBIND (Linux): prefer symbols within the DSO over the ircd's own
	 *             globals, preventing accidental symbol hijacking between modules. */
#ifdef RTLD_DEEPBIND
	tmpptr = dlopen(path, RTLD_LOCAL | RTLD_NOW | RTLD_DEEPBIND);
#else
	tmpptr = dlopen(path, RTLD_LOCAL | RTLD_NOW);
#endif

	if(tmpptr == NULL)
	{
		const char *err = dlerror();

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				     "Error loading module %s: %s", mod_displayname, err);
		ilog(L_MAIN, "Error loading module %s: %s", mod_displayname, err);
		op_free(mod_displayname);
		return false;
	}

	/*
	 * _mheader is actually a struct mapi_mheader_*, but mapi_version
	 * is always the first member of this structure, so we treate it
	 * as a single int in order to determine the API version.
	 *      -larne.
	 */
	/* _mheader is guaranteed visible: modules are built with -fvisibility=hidden
	 * and DECLARE_MODULE_AV{1,2} marks _mheader __attribute__((visibility("default"))). */
	mapi_version = (int *) (uintptr_t) dlsym(tmpptr, "_mheader");
	if(mapi_version == NULL || MAPI_MAGIC(*mapi_version) != MAPI_MAGIC_HDR)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				     "Data format error: module %s has no MAPI header.",
				     mod_displayname);
		ilog(L_MAIN, "Data format error: module %s has no MAPI header.", mod_displayname);
		(void) dlclose(tmpptr);
		op_free(mod_displayname);
		return false;
	}

	switch (MAPI_VERSION(*mapi_version))
	{
	case 1:
		{
			struct mapi_mheader_av1 *mheader = (struct mapi_mheader_av1 *)(void *)mapi_version;	/* see above */
			if(mheader->mapi_register && (mheader->mapi_register() == -1))
			{
				ilog(L_MAIN, "Module %s indicated failure during load.",
				     mod_displayname);
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
						     "Module %s indicated failure during load.",
						     mod_displayname);
				dlclose(tmpptr);
				op_free(mod_displayname);
				return false;
			}
			if(mheader->mapi_command_list)
			{
				struct Message **m;
				for (m = mheader->mapi_command_list; *m; ++m)
					mod_add_cmd(*m);
			}

			if(mheader->mapi_hook_list)
			{
				mapi_hlist_av1 *m;
				for (m = mheader->mapi_hook_list; m->hapi_name; ++m)
					*m->hapi_id = register_hook(m->hapi_name);
			}

			if(mheader->mapi_hfn_list)
			{
				mapi_hfn_list_av1 *m;
				for (m = mheader->mapi_hfn_list; m->hapi_name; ++m)
					add_hook(m->hapi_name, m->fn);
			}

			ver = mheader->mapi_module_version;
			break;
		}
	case 2:
		{
			struct mapi_mheader_av2 *mheader = (struct mapi_mheader_av2 *)(void *)mapi_version;     /* see above */

			if(mheader->mapi_cap_list)
			{
				mapi_cap_list_av2 *m;
				for (m = mheader->mapi_cap_list; m->cap_name; ++m)
				{
					struct CapabilityIndex *idx;
					int result;

					switch (m->cap_index)
					{
					case MAPI_CAP_CLIENT:
						idx = cli_capindex;
						break;
					case MAPI_CAP_SERVER:
						idx = serv_capindex;
						break;
					default:
						sendto_realops_snomask(SNO_GENERAL, L_ALL,
							"Unknown/unsupported CAP index found of type %d on capability %s when loading %s",
							m->cap_index, m->cap_name, mod_displayname);
						ilog(L_MAIN,
							"Unknown/unsupported CAP index found of type %d on capability %s when loading %s",
							m->cap_index, m->cap_name, mod_displayname);
						continue;
					}

					result = capability_put(idx, m->cap_name, m->cap_ownerdata);
					if (m->cap_id != NULL)
						*(m->cap_id) = result;
				}
			}

			if(mheader->mapi_register && (mheader->mapi_register() == -1))
			{
				ilog(L_MAIN, "Module %s indicated failure during load.",
					mod_displayname);
				sendto_realops_snomask(SNO_GENERAL, L_ALL,
						     "Module %s indicated failure during load.",
						     mod_displayname);
				mod_orphan_caps(mheader->mapi_cap_list, NULL);
				dlclose(tmpptr);
				op_free(mod_displayname);
				return false;
			}

			/* Basic date code checks
			 *
			 * Don't make them fatal, but do complain about differences within a certain time frame.
			 * Later on if there are major API changes we can add fatal checks.
			 * -- Elizafox
			 */
			if(mheader->mapi_datecode != datecode && mheader->mapi_datecode > 0)
			{
				long int delta = datecode - mheader->mapi_datecode;
				if (delta > MOD_WARN_DELTA)
				{
					delta /= 86400;
					iwarn("Module %s build date is out of sync with ircd build date by %ld days, expect problems",
						mod_displayname, delta);
					sendto_realops_snomask(SNO_GENERAL, L_ALL,
						"Module %s build date is out of sync with ircd build date by %ld days, expect problems",
						mod_displayname, delta);
				}
			}

			if(mheader->mapi_command_list)
			{
				struct Message **m;
				for (m = mheader->mapi_command_list; *m; ++m)
					mod_add_cmd(*m);
			}

			if(mheader->mapi_hook_list)
			{
				mapi_hlist_av1 *m;
				for (m = mheader->mapi_hook_list; m->hapi_name; ++m)
					*m->hapi_id = register_hook(m->hapi_name);
			}

			if(mheader->mapi_hfn_list)
			{
				mapi_hfn_list_av1 *m;
				for (m = mheader->mapi_hfn_list; m->hapi_name; ++m)
				{
					int priority = m->priority;
					if (priority == 0)
						priority = HOOK_NORMAL;
					add_hook_prio(m->hapi_name, m->fn, priority);
				}
			}

			/* New in MAPI v2 - version replacement */
			ver = mheader->mapi_module_version ? mheader->mapi_module_version : ircd_version;
			description = mheader->mapi_module_description;
		}

		break;
	default:
		ilog(L_MAIN, "Module %s has unknown/unsupported MAPI version %d.",
		     mod_displayname, MAPI_VERSION(*mapi_version));
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				     "Module %s has unknown/unsupported MAPI version %d.",
				     mod_displayname, *mapi_version);
		dlclose(tmpptr);
		op_free(mod_displayname);
		return false;
	}

	if(ver == NULL)
		ver = unknown_ver;

	if(description == NULL)
		description = unknown_description;

	mod = op_malloc(sizeof(struct module));
	mod->address = tmpptr;
	mod->version = ver;
	mod->description = description;
	mod->core = core;
	mod->name = op_strdup(mod_displayname);
	mod->mapi_header = mapi_version;
	mod->mapi_version = MAPI_VERSION(*mapi_version);
	mod->origin = origin;
	mod->path = op_strdup(path);
	op_dlinkAdd(mod, &mod->node, &module_list);

	if(warn)
	{
		const char *o;

		switch (origin)
		{
		case MAPI_ORIGIN_EXTENSION:
			o = "extension";
			break;
		case MAPI_ORIGIN_CORE:
			o = "core";
			break;
		default:
			o = "unknown";
			break;
		}

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				     "Module %s [version: %s; MAPI version: %d; origin: %s; description: \"%s\"] loaded at %p",
				     mod_displayname, ver, MAPI_VERSION(*mapi_version), o, description,
				     (void *) tmpptr);
		ilog(L_MAIN, "Module %s [version: %s; MAPI version: %d; origin: %s; description: \"%s\"] loaded at %p",
		     mod_displayname, ver, MAPI_VERSION(*mapi_version), o, description, (void *) tmpptr);
	}
	op_free(mod_displayname);
	return true;
}

void
modules_do_reload(void *info_)
{
	struct modreload *info = info_;
	struct module *mod;
	int check_core;
	int origin;
	char *m_bn = op_basename(info->module);
	char *path;
	struct Client *source_p = find_id(info->id);

	if((mod = findmodule_byname(m_bn)) == NULL)
	{
		if (source_p) sendto_one_notice(source_p, ":Module %s is not loaded", m_bn);
		op_free(info);
		op_free(m_bn);
		return;
	}

	origin = mod->origin;
	check_core = mod->core;
	path = op_strdup(mod->path);

	mod_remember_clicaps();

	if(unload_one_module(m_bn, true) == false)
	{
		if (source_p) sendto_one_notice(source_p, ":Module %s is not loaded", m_bn);
		op_free(info);
		op_free(m_bn);
		op_free(path);
		return;
	}

	if((load_a_module(path, true, origin, check_core) == false) && check_core)
	{
		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
				     "Error reloading core module: %s: terminating ircd", m_bn);
		ilog(L_MAIN, "Error loading core module %s: terminating ircd", m_bn);
		exit(0);
	}

	mod_notify_clicaps();

	op_free(info);
	op_free(m_bn);
	op_free(path);
}

void
modules_do_restart(void *unused)
{
	unsigned int modnum = 0;
	op_dlink_node *ptr, *nptr;

	mod_remember_clicaps();

	OP_DLINK_FOREACH_SAFE(ptr, nptr, module_list.head)
	{
		struct module *mod = ptr->data;
		if(!unload_one_module(mod->name, false))
		{
			ilog(L_MAIN, "Module Restart: %s was not unloaded %s",
			     mod->name,
			     mod->core? "(core module)" : "");

			if(!mod->core)
				sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
				                       "Module Restart: %s failed to unload",
				                       mod->name);
			continue;
		}

		modnum++;
	}

	load_all_modules(false);
	load_core_modules(false);
	rehash(false);

	mod_notify_clicaps();

	sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			     "Module Restart: %u modules unloaded, %lu modules loaded",
			     modnum, op_dlink_list_length(&module_list));
	ilog(L_MAIN, "Module Restart: %u modules unloaded, %lu modules loaded", modnum, op_dlink_list_length(&module_list));
}
