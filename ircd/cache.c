/*
 * ircd-ratbox: an advanced Internet Relay Chat Daemon(ircd).
 * cache.c - code for caching files
 *
 * Copyright (C) 2003 Lee Hardy <lee@leeh.co.uk>
 * Copyright (C) 2003-2005 ircd-ratbox development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 * 2.Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3.The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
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
#include "ircd_defs.h"
#include "s_conf.h"
#include "client.h"
#include "hash.h"
#include "cache.h"
#include "listener.h"
#include "op_dictionary.h"
#include "numeric.h"
#include "send.h"

struct cachefile *user_motd = NULL;
struct cachefile *oper_motd = NULL;
struct cacheline *emptyline = NULL;
op_dlink_list links_cache_list;
char user_motd_changed[MAX_DATE_STRING];

op_dictionary *help_dict_oper = NULL;
op_dictionary *help_dict_user = NULL;

void
init_cache(void)
{
	emptyline = op_malloc(sizeof(struct cacheline));
	emptyline->data = op_strdup(" ");

	user_motd_changed[0] = '\0';

	user_motd = cache_file(ircd_paths[IRCD_PATH_IRCD_MOTD], "ircd.motd", 0);
	oper_motd = cache_file(ircd_paths[IRCD_PATH_IRCD_OMOTD], "opers.motd", 0);
	memset(&links_cache_list, 0, sizeof(links_cache_list));

	help_dict_oper = op_dictionary_create("oper help", op_dict_strcasecmp);
	help_dict_user = op_dictionary_create("user help", op_dict_strcasecmp);
}

/* Expand tab characters to 8 spaces, truncating at destlen-1. */
static size_t
untabify(char *dest, const char *src, size_t destlen)
{
	size_t written = 0;
	char *d = dest;

	for(const char *s = src; *s != '\0' && written < destlen - 1; s++)
	{
		if(*s == '\t')
		{
			for(size_t i = 0; i < 8 && written < destlen - 1; i++, written++, d++)
				*d = ' ';
		}
		else
		{
			*d++ = *s;
			written++;
		}
	}

	*d = '\0';
	return written;
}

struct cachefile *
cache_file(const char *filename, const char *shortname, int flags)
{
	FILE *in;
	struct cachefile *cacheptr;
	char line[BUFSIZE];
	char *p;

	if((in = fopen(filename, "r")) == NULL)
		return NULL;

	cacheptr = op_malloc(sizeof(struct cachefile));
	op_strlcpy(cacheptr->name, shortname, sizeof(cacheptr->name));
	cacheptr->flags = flags;

	while(fgets(line, sizeof(line), in) != NULL)
	{
		if((p = strpbrk(line, "\r\n")) != NULL)
			*p = '\0';

		if(!EmptyString(line))
		{
			char expanded[BUFSIZE];
			struct cacheline *lineptr = op_malloc(sizeof(struct cacheline));

			untabify(expanded, line, sizeof(expanded));
			lineptr->data = op_strdup(expanded);

			op_dlinkAddTail(lineptr, &lineptr->linenode, &cacheptr->contents);
		}
		else
			op_dlinkAddTailAlloc(emptyline, &cacheptr->contents);
	}

	if(op_dlink_list_length(&cacheptr->contents) == 0)
	{
		op_free(cacheptr);
		cacheptr = NULL;
	}

	fclose(in);
	return cacheptr;
}

void
cache_links(void *unused)
{
	struct Client *target_p;
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;
	char *links_line;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, links_cache_list.head)
	{
		op_free(ptr->data);
		op_free_dlink_node(ptr);
	}

	links_cache_list.head = links_cache_list.tail = NULL;
	links_cache_list.length = 0;

	OP_DLINK_FOREACH(ptr, global_serv_list.head)
	{
		target_p = ptr->data;

		if(IsMe(target_p) ||
		   (IsHidden(target_p) && !ConfigServerHide.disable_hidden))
			continue;

		links_line = op_malloc(LINKSLINELEN);
		snprintf(links_line, LINKSLINELEN, "%s %s :1 %s",
			   target_p->name, me.name,
			   target_p->info[0] ? target_p->info : "(Unknown Location)");

		op_dlinkAddTailAlloc(links_line, &links_cache_list);
	}
}

void
free_cachefile(struct cachefile *cacheptr)
{
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;

	if(cacheptr == NULL)
		return;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, cacheptr->contents.head)
	{
		if(ptr->data != emptyline)
		{
			struct cacheline *line = ptr->data;
			op_free(line->data);
			op_free(line);
		}
		else
			op_free_dlink_node(ptr);
	}

	op_free(cacheptr);
}

void
load_help(void)
{
	char filename[PATH_MAX];
	struct cachefile *cacheptr;
	op_dictionary_iter iter;
#ifndef _WIN32
	DIR *helpfile_dir = NULL;
	struct dirent *ldirent = NULL;
#endif
#if defined(S_ISLNK) && defined(HAVE_LSTAT)
	struct stat sb;
#endif

	OP_DICTIONARY_FOREACH(cacheptr, &iter, help_dict_oper)
	{
		op_dictionary_delete(help_dict_oper, cacheptr->name);
		free_cachefile(cacheptr);
	}
	OP_DICTIONARY_FOREACH(cacheptr, &iter, help_dict_user)
	{
		op_dictionary_delete(help_dict_user, cacheptr->name);
		free_cachefile(cacheptr);
	}

#ifdef _WIN32
	/* Windows: use FindFirstFile / FindNextFile. */
	{
		WIN32_FIND_DATAA fd;
		HANDLE hFind;
		char pattern[PATH_MAX];

		snprintf(pattern, sizeof(pattern), "%s\\*",
		         ircd_paths[IRCD_PATH_OPERHELP]);
		hFind = FindFirstFileA(pattern, &fd);
		if(hFind != INVALID_HANDLE_VALUE)
		{
			do
			{
				if(fd.cFileName[0] == '.')
					continue;
				snprintf(filename, sizeof(filename), "%s\\%s",
				         ircd_paths[IRCD_PATH_OPERHELP], fd.cFileName);
				cacheptr = cache_file(filename, fd.cFileName, HELP_OPER);
				if(cacheptr != NULL)
					op_dictionary_add(help_dict_oper, cacheptr->name, cacheptr);
			}
			while(FindNextFileA(hFind, &fd));
			FindClose(hFind);
		}

		snprintf(pattern, sizeof(pattern), "%s\\*",
		         ircd_paths[IRCD_PATH_USERHELP]);
		hFind = FindFirstFileA(pattern, &fd);
		if(hFind != INVALID_HANDLE_VALUE)
		{
			do
			{
				if(fd.cFileName[0] == '.')
					continue;
				snprintf(filename, sizeof(filename), "%s\\%s",
				         ircd_paths[IRCD_PATH_USERHELP], fd.cFileName);
				cacheptr = cache_file(filename, fd.cFileName, HELP_USER);
				if(cacheptr != NULL)
					op_dictionary_add(help_dict_user, cacheptr->name, cacheptr);
			}
			while(FindNextFileA(hFind, &fd));
			FindClose(hFind);
		}
	}
#else
	/* POSIX: opendir / readdir / closedir */
	helpfile_dir = opendir(ircd_paths[IRCD_PATH_OPERHELP]);
	if(helpfile_dir == NULL)
		return;

	while((ldirent = readdir(helpfile_dir)) != NULL)
	{
		if(ldirent->d_name[0] == '.')
			continue;
		snprintf(filename, sizeof(filename), "%s%c%s",
			 ircd_paths[IRCD_PATH_OPERHELP], OP_PATH_SEPARATOR, ldirent->d_name);
		cacheptr = cache_file(filename, ldirent->d_name, HELP_OPER);
		if(cacheptr != NULL)
			op_dictionary_add(help_dict_oper, cacheptr->name, cacheptr);
	}
	closedir(helpfile_dir);

	helpfile_dir = opendir(ircd_paths[IRCD_PATH_USERHELP]);
	if(helpfile_dir == NULL)
		return;

	while((ldirent = readdir(helpfile_dir)) != NULL)
	{
		if(ldirent->d_name[0] == '.')
			continue;
		snprintf(filename, sizeof(filename), "%s%c%s",
			 ircd_paths[IRCD_PATH_USERHELP], OP_PATH_SEPARATOR, ldirent->d_name);

# if defined(S_ISLNK) && defined(HAVE_LSTAT)
		if(lstat(filename, &sb) < 0)
			continue;

		if(S_ISLNK(sb.st_mode))
		{
			cacheptr = op_dictionary_retrieve(help_dict_oper, ldirent->d_name);
			if(cacheptr != NULL)
			{
				cacheptr->flags |= HELP_USER;
				continue;
			}
		}
# endif

		cacheptr = cache_file(filename, ldirent->d_name, HELP_USER);
		if(cacheptr != NULL)
			op_dictionary_add(help_dict_user, cacheptr->name, cacheptr);
	}
	closedir(helpfile_dir);
#endif /* _WIN32 */
}

void
send_user_motd(struct Client *source_p)
{
	struct cacheline *lineptr;
	op_dlink_node *ptr;
	const char *myname = get_id(&me, source_p);
	const char *nick = get_id(source_p, source_p);
	const struct Listener *lst = source_p->localClient
	                             ? source_p->localClient->listener : NULL;
	struct cachefile *motd = (lst && lst->motd) ? lst->motd : user_motd;

	if(motd == NULL || op_dlink_list_length(&motd->contents) == 0)
	{
		sendto_one(source_p, form_str(ERR_NOMOTD), myname, nick);
		return;
	}

	sendto_one(source_p, form_str(RPL_MOTDSTART), myname, nick,
		   listener_server_name(lst));

	OP_DLINK_FOREACH(ptr, motd->contents.head)
	{
		lineptr = ptr->data;
		sendto_one(source_p, form_str(RPL_MOTD), myname, nick, lineptr->data);
	}

	sendto_one(source_p, form_str(RPL_ENDOFMOTD), myname, nick);
}

void
cache_user_motd(void)
{
	struct stat sb;
	struct tm *local_tm;

	if(stat(ircd_paths[IRCD_PATH_IRCD_MOTD], &sb) == 0)
	{
		local_tm = localtime(&sb.st_mtime);

		if(local_tm != NULL)
		{
			snprintf(user_motd_changed, sizeof(user_motd_changed),
				 "%d/%d/%d %d:%d",
				 local_tm->tm_mday, local_tm->tm_mon + 1,
				 1900 + local_tm->tm_year, local_tm->tm_hour,
				 local_tm->tm_min);
		}
	}

	free_cachefile(user_motd);
	user_motd = cache_file(ircd_paths[IRCD_PATH_IRCD_MOTD], "ircd.motd", 0);
}

void
send_oper_motd(struct Client *source_p)
{
	struct cacheline *lineptr;
	op_dlink_node *ptr;

	if(oper_motd == NULL || op_dlink_list_length(&oper_motd->contents) == 0)
		return;

	sendto_one(source_p, form_str(RPL_OMOTDSTART), me.name, source_p->name);

	OP_DLINK_FOREACH(ptr, oper_motd->contents.head)
	{
		lineptr = ptr->data;
		sendto_one(source_p, form_str(RPL_OMOTD),
			   me.name, source_p->name, lineptr->data);
	}

	sendto_one(source_p, form_str(RPL_ENDOFOMOTD), me.name, source_p->name);
}
