/*
 * ophion: an advanced internet relay chat daemon.
 * logger.c: Log file management.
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
#include "ircd_defs.h"
#include "logger.h"
#include "s_conf.h"
#include "send.h"
#include "client.h"
#include "s_serv.h"
#include "hook.h"

static FILE *log_main;
static FILE *log_user;
static FILE *log_fuser;
static FILE *log_oper;
static FILE *log_foper;
static FILE *log_server;
static FILE *log_kill;
static FILE *log_kline;
static FILE *log_operspy;
static FILE *log_ioerror;
static FILE *log_ssl;

struct log_struct
{
	char **name;
	FILE **logfile;
};

static struct log_struct log_table[LAST_LOGFILE] =
{
	{ NULL,                                 &log_main    },
	{ &ConfigFileEntry.fname_userlog,       &log_user    },
	{ &ConfigFileEntry.fname_fuserlog,      &log_fuser   },
	{ &ConfigFileEntry.fname_operlog,       &log_oper    },
	{ &ConfigFileEntry.fname_foperlog,      &log_foper   },
	{ &ConfigFileEntry.fname_serverlog,     &log_server  },
	{ &ConfigFileEntry.fname_killlog,       &log_kill    },
	{ &ConfigFileEntry.fname_klinelog,      &log_kline   },
	{ &ConfigFileEntry.fname_operspylog,    &log_operspy },
	{ &ConfigFileEntry.fname_ioerrorlog,    &log_ioerror },
	{ &ConfigFileEntry.fname_ssllog,        &log_ssl     }
};

static void
check_logdir_access(const char *filename)
{
	char buf[512];
	char *d = op_dirname(filename);
	char *dir = LOCAL_COPY(d);
	op_free(d);

	if(access(dir, F_OK) == -1)
	{
		if(mkdir(dir, 0750) != 0 && errno != EEXIST)
		{
			snprintf(buf, sizeof(buf),
				"WARNING: Unable to access logfile %s - parent directory %s "
				"does not exist and could not be created: %s",
				filename, dir, strerror(errno));
			if(testing_conf || server_state_foreground)
				fprintf(stderr, "%s\n", buf);
			sendto_realops_snomask(SNO_GENERAL, L_ALL, "%s", buf);
			return;
		}
	}

	if(access(filename, F_OK) == -1)
	{
		if(access(dir, W_OK) == -1)
		{
			snprintf(buf, sizeof(buf),
				"WARNING: Unable to access logfile %s - access to parent "
				"directory %s failed: %s",
				filename, dir, strerror(errno));
			if(testing_conf || server_state_foreground)
				fprintf(stderr, "%s\n", buf);
			sendto_realops_snomask(SNO_GENERAL, L_ALL, "%s", buf);
		}
		return;
	}

	if(access(filename, W_OK) == -1)
	{
		snprintf(buf, sizeof(buf),
			"WARNING: Access denied for logfile %s: %s",
			filename, strerror(errno));
		if(testing_conf || server_state_foreground)
			fprintf(stderr, "%s\n", buf);
		sendto_realops_snomask(SNO_GENERAL, L_ALL, "%s", buf);
	}
}

void
init_main_logfile(void)
{
	check_logdir_access(logFileName);
	if(log_main == NULL)
		log_main = fopen(logFileName, "a");
}

void
open_logfiles(void)
{
	close_logfiles();

	log_main = fopen(logFileName, "a");

	for(int i = 1; i < LAST_LOGFILE; i++)
	{
		if(!EmptyString(*log_table[i].name))
		{
			check_logdir_access(*log_table[i].name);
			*log_table[i].logfile = fopen(*log_table[i].name, "a");
		}
	}
}

void
close_logfiles(void)
{
	if(log_main != NULL)
	{
		fclose(log_main);
		log_main = NULL;
	}

	for(int i = 1; i < LAST_LOGFILE; i++)
	{
		if(*log_table[i].logfile != NULL)
		{
			fclose(*log_table[i].logfile);
			*log_table[i].logfile = NULL;
		}
	}
}

void
ilog(ilogfile dest, const char *format, ...)
{
	FILE *logfile = *log_table[dest].logfile;
	char buf[BUFSIZE];
	char buf2[MAX_DATE_STRING + 1 + BUFSIZE + 1];
	va_list args;

	if(logfile == NULL)
		return;

	va_start(args, format);
	vsnprintf(buf, sizeof(buf), format, args);
	va_end(args);

	snprintf(buf2, sizeof(buf2), "%s %s\n", smalldate(op_current_time()), buf);

	if(fputs(buf2, logfile) < 0)
	{
		fclose(logfile);
		*log_table[dest].logfile = NULL;
		return;
	}

	fflush(logfile);
}

static void
log_stderr(const char *domain, const char *buf)
{
	if(domain == NULL || buf == NULL)
		return;

	fprintf(stderr, "%8s: %s\n", domain, buf);
}

void
idebug(const char *format, ...)
{
#ifndef NDEBUG
	char buf[BUFSIZE];
	va_list args;

	va_start(args, format);
	vsnprintf(buf, sizeof(buf), format, args);
	va_end(args);

	log_stderr("debug", buf);
	ilog(L_MAIN, "%s", buf);
#endif
}

void
inotice(const char *format, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, format);
	vsnprintf(buf, sizeof(buf), format, args);
	va_end(args);

	log_stderr("notice", buf);
	ilog(L_MAIN, "%s", buf);
}

void
iwarn(const char *format, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, format);
	vsnprintf(buf, sizeof(buf), format, args);
	va_end(args);

	log_stderr("warning", buf);
	ilog(L_MAIN, "%s", buf);
}

void
ierror(const char *format, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, format);
	vsnprintf(buf, sizeof(buf), format, args);
	va_end(args);

	log_stderr("error", buf);
	ilog(L_MAIN, "%s", buf);
}

void
report_operspy(struct Client *source_p, const char *token, const char *arg)
{
	if(MyClient(source_p))
		sendto_match_servs(source_p, "*", CAP_ENCAP, NOCAPS,
				   "ENCAP * OPERSPY %s %s",
				   token, arg ? arg : "");

	ilog(L_OPERSPY, "OPERSPY %s %s %s",
	     get_oper_name(source_p), token, arg ? arg : "");

	hook_cdata hdata;
	hdata.client = source_p;
	hdata.arg1 = token;
	hdata.arg2 = arg;
	call_hook(h_operspy, &hdata);
}

const char *
smalldate(time_t ltime)
{
	static char buf[MAX_DATE_STRING];
	struct tm *lt = localtime(&ltime);

	snprintf(buf, sizeof(buf), "%d/%d/%d %02d.%02d",
		    lt->tm_year + 1900, lt->tm_mon + 1,
		    lt->tm_mday, lt->tm_hour, lt->tm_min);

	return buf;
}

void
ilog_error(const char *error)
{
	int e = errno;

	ilog(L_IOERROR, "%s: %d (%s)", error, e, strerror(e));
	sendto_realops_snomask(SNO_DEBUG, L_ALL, "%s: %d (%s)", error, e, strerror(e));
}
