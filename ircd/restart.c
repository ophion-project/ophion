/*
 *  Ophion IRC Daemon
 *  restart.c: Functions to allow the ircd to restart.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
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
 */

#include "stdinc.h"
#include "restart.h"
#include "ircd.h"
#include "send.h"
#include "logger.h"
#include "s_conf.h"
#include "client.h"
#include "ircd_signal.h"

/* external var */
extern char * const *myargv;

void
restart(const char *mesg)
{
	static bool was_here = false;	/* redundant due to restarting flag below */

	if(was_here)
		abort();
	was_here = true;

	ilog(L_MAIN, "Restarting Server because: %s", mesg);

	server_reboot();
}

void
server_reboot(void)
{
	char path[PATH_MAX+1];

	sendto_realops_snomask(SNO_GENERAL, L_ALL, "Restarting server...");

	ilog(L_MAIN, "Restarting server...");

	/*
	 * XXX we used to call flush_connections() here. But since this routine
	 * doesn't exist anymore, we won't be flushing. This is ok, since
	 * when close handlers come into existance, op_close() will be called
	 * below, and the data flushing will be implicit.
	 *    -- adrian
	 *
	 * bah, for now, the program ain't coming back to here, so forcibly
	 * close everything the "wrong" way for now, and just LEAVE...
	 */
#ifndef _WIN32
	{
		int i;
		for (i = 0; i < maxconnections; ++i)
			close(i);
	}
	unlink(pidFileName);
	execv(ircd_paths[IRCD_PATH_IRCD_EXEC], (void *)myargv);

	/* use this if execv of SPATH fails */
	snprintf(path, sizeof(path), "%s%cbin%circd",
	         ConfigFileEntry.dpath, OP_PATH_SEPARATOR, OP_PATH_SEPARATOR);
	execv(path, (void *)myargv);
	exit(-1);
#else
	/*
	 * Windows: rebuild a command-line string from myargv and launch a new
	 * process with CreateProcess, then exit this one.
	 */
	{
		STARTUPINFOA        si;
		PROCESS_INFORMATION pi;
		char cmdline[4096];
		int  off = 0;
		int  arg;

		/* Build quoted command line: "arg0" "arg1" ... */
		for (arg = 0; myargv[arg] != NULL && off < (int)sizeof(cmdline) - 4; arg++)
		{
			if (arg > 0)
				cmdline[off++] = ' ';
			cmdline[off++] = '"';
			strncpy(cmdline + off, myargv[arg],
			        sizeof(cmdline) - off - 2);
			off += (int)strlen(myargv[arg]);
			if (off >= (int)sizeof(cmdline) - 2)
				off = (int)sizeof(cmdline) - 2;
			cmdline[off++] = '"';
		}
		cmdline[off] = '\0';

		memset(&si, 0, sizeof(si));
		si.cb = sizeof(si);
		memset(&pi, 0, sizeof(pi));

		/* Delete the PID file before restarting. */
		DeleteFileA(pidFileName);

		if (CreateProcessA(ircd_paths[IRCD_PATH_IRCD_EXEC],
		                   cmdline, NULL, NULL, FALSE,
		                   0, NULL, NULL, &si, &pi))
		{
			CloseHandle(pi.hProcess);
			CloseHandle(pi.hThread);
		}
		else
		{
			/* Fallback: try the bin/ircd path. */
			snprintf(path, sizeof(path), "%s%cbin%circd.exe",
			         ConfigFileEntry.dpath,
			         OP_PATH_SEPARATOR, OP_PATH_SEPARATOR);
			if (CreateProcessA(path, cmdline, NULL, NULL, FALSE,
			                   0, NULL, NULL, &si, &pi))
			{
				CloseHandle(pi.hProcess);
				CloseHandle(pi.hThread);
			}
		}
		ExitProcess(0);
	}
#endif /* !_WIN32 */
}
