/*
 * ophion: next-generation ircd.
 * ircd.c: Server startup, initialization, and main event loop entry point.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2008 ircd-ratbox development team
 * Copyright (C) 2005-2013 charybdis development team
 * Copyright (C) 2025-2026 ophion development team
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

#include "op_lib.h"
#include "stdinc.h"
#include "setup.h"
#include "defaults.h"
#include "ircd.h"
#include "channel.h"
#include "class.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd_signal.h"
#include "msg.h"
#include "hostmask.h"
#include "numeric.h"
#include "parse.h"
#include "restart.h"
#include "s_conf.h"
#include "logger.h"
#include "s_serv.h"
#include "s_user.h"
#include "s_stats.h"
#include "scache.h"
#include "send.h"
#include "supported.h"
#include "whowas.h"
#include "modules.h"
#include "pymod.h"
#include "hook.h"
#include "ircd_getopt.h"
#include "newconf.h"
#include "reject.h"
#include "s_newconf.h"
#include "cache.h"
#include "monitor.h"
#include "patchlevel.h"
#include "serno.h"
#include "services.h"
#include "sslproc.h"
#include "wsproc.h"
#include "chmode.h"
#include "privilege.h"
#include "bans_db.h"
#include "authproc.h"
#include "operhash.h"
#include "discordproc.h"
#include "geoip.h"

/* -------------------------------------------------------------------------
 * Global state
 * ---------------------------------------------------------------------- */

struct SetOptions GlobalSetOptions;

struct config_file_entry   ConfigFileEntry;
struct config_features_entry ConfigFeatures;
struct config_geoip_entry  ConfigGeoIP;
struct server_info         ServerInfo;
struct admin_info          AdminInfo;
struct sts_info            STSInfo;

struct Counter          Count;
struct ServerStatistics ServerStats;

int maxconnections;
struct Client    me;
struct LocalUser meLocalUser;

op_dlink_list global_client_list;
op_dlink_list unknown_list;
op_dlink_list lclient_list;
op_dlink_list serv_list;
op_dlink_list global_serv_list;
op_dlink_list local_oper_list;
op_dlink_list oper_list;

char * const *myargv;

volatile sig_atomic_t dorehash     = false;
volatile sig_atomic_t dorehashbans = false;
volatile sig_atomic_t doremotd     = false;
volatile sig_atomic_t do_shutdown  = false;

bool kline_queued           = false;
bool server_state_foreground = false;
bool opers_see_all_users    = false;
bool ircd_ssl_ok            = false;
bool ircd_zlib_ok           = true;

int    testing_conf  = 0;
time_t startup_time;

int default_server_capabs;

/* -------------------------------------------------------------------------
 * Compile-time path table
 * ---------------------------------------------------------------------- */

const char *ircd_paths[IRCD_PATH_COUNT] = {
	[IRCD_PATH_PREFIX]          = DPATH,
	[IRCD_PATH_MODULES]         = MODPATH,
	[IRCD_PATH_AUTOLOAD_MODULES]= AUTOMODPATH,
	[IRCD_PATH_ETC]             = ETCPATH,
	[IRCD_PATH_LOG]             = LOGPATH,
	[IRCD_PATH_USERHELP]        = UHPATH,
	[IRCD_PATH_OPERHELP]        = HPATH,
	[IRCD_PATH_IRCD_EXEC]       = SPATH,
	[IRCD_PATH_IRCD_CONF]       = CPATH,
	[IRCD_PATH_IRCD_MOTD]       = MPATH,
	[IRCD_PATH_IRCD_LOG]        = LPATH,
	[IRCD_PATH_IRCD_PID]        = PPATH,
	[IRCD_PATH_IRCD_OMOTD]      = OPATH,
	[IRCD_PATH_BANDB]           = DBPATH,
	[IRCD_PATH_BIN]             = BINPATH,
	[IRCD_PATH_LIBEXEC]         = PKGLIBEXECDIR,
	[IRCD_PATH_PYTHON_MODULES]  = MODPATH "/python",
};

const char *ircd_pathnames[IRCD_PATH_COUNT] = {
	[IRCD_PATH_PREFIX]          = "prefix",
	[IRCD_PATH_MODULES]         = "modules",
	[IRCD_PATH_AUTOLOAD_MODULES]= "autoload modules",
	[IRCD_PATH_ETC]             = "config",
	[IRCD_PATH_LOG]             = "log",
	[IRCD_PATH_USERHELP]        = "user help",
	[IRCD_PATH_OPERHELP]        = "oper help",
	[IRCD_PATH_IRCD_EXEC]       = "ircd binary",
	[IRCD_PATH_IRCD_CONF]       = "ircd.conf",
	[IRCD_PATH_IRCD_MOTD]       = "ircd.motd",
	[IRCD_PATH_IRCD_LOG]        = "ircd.log",
	[IRCD_PATH_IRCD_PID]        = "ircd.pid",
	[IRCD_PATH_IRCD_OMOTD]      = "oper motd",
	[IRCD_PATH_BANDB]           = "ban database",
	[IRCD_PATH_BIN]             = "binary dir",
	[IRCD_PATH_LIBEXEC]         = "libexec dir",
	[IRCD_PATH_PYTHON_MODULES]  = "python modules",
};

const char *logFileName = NULL;
const char *pidFileName = NULL;

/* -------------------------------------------------------------------------
 * Event loop lag tracking
 * ---------------------------------------------------------------------- */

unsigned long      loop_lag_max_ms   = 0;
unsigned long long loop_lag_total_ms = 0;
unsigned long      loop_lag_count    = 0;

#ifdef _WIN32
static ULONGLONG loop_lag_last_ms = 0;
#else
static struct timespec loop_lag_last;
#endif

static void
check_loop_lag(void *unused)
{
	(void)unused;

#ifdef _WIN32
	ULONGLONG now_ms = GetTickCount64();
	if(loop_lag_last_ms != 0)
	{
		ULONGLONG diff = now_ms - loop_lag_last_ms;
		/* Clamp to LONG_MAX so the cast is always safe; any diff >~24 days
		 * is lag by definition and will be capped by loop_lag_max_ms. */
		long elapsed_ms = (diff > (ULONGLONG)LONG_MAX) ? LONG_MAX : (long)diff;
		long lag_ms = elapsed_ms - 1000L;
		if(lag_ms > 0)
		{
			if((unsigned long)lag_ms > loop_lag_max_ms)
				loop_lag_max_ms = (unsigned long)lag_ms;
			loop_lag_total_ms += (unsigned long long)lag_ms;
		}
		loop_lag_count++;
	}
	loop_lag_last_ms = now_ms;
#else
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);

	if(loop_lag_last.tv_sec != 0)
	{
		time_t sec_diff  = now.tv_sec - loop_lag_last.tv_sec;
		long   nsec_diff = now.tv_nsec - loop_lag_last.tv_nsec;
		/* Clamp before multiplying to avoid overflow on 32-bit long
		 * (mirrors the Windows ULONGLONG→LONG_MAX clamp above). */
		long elapsed_ms = (sec_diff > (time_t)(LONG_MAX / 1000L))
		                ? LONG_MAX
		                : sec_diff * 1000L + nsec_diff / 1000000L;
		long lag_ms = elapsed_ms - 1000L;
		if(lag_ms > 0)
		{
			if((unsigned long)lag_ms > loop_lag_max_ms)
				loop_lag_max_ms = (unsigned long)lag_ms;
			loop_lag_total_ms += (unsigned long long)lag_ms;
		}
		loop_lag_count++;
	}
	loop_lag_last = now;
#endif /* _WIN32 */
}

/* -------------------------------------------------------------------------
 * SID derivation
 * ---------------------------------------------------------------------- */

/*
 * generate_sid_from_name - deterministically derive a valid TS6 SID from a
 * server name using FNV-1a.  SID format: digit [0-9], two alphanumerics
 * [0-9A-Z].  Produces 12,960 distinct values — sufficient for most nets.
 */
static void
generate_sid_from_name(const char *name, char sid[4])
{
	static const char sid_chars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	uint32_t h = 2166136261u;

	if(!name || !*name)
	{
		memcpy(sid, "0AA", 4);
		return;
	}

	for(const unsigned char *p = (const unsigned char *)name; *p; p++)
	{
		h ^= *p;
		h *= 16777619u;
	}

	sid[0] = '0' + (h % 10);
	sid[1] = sid_chars[(h / 10)  % 36];
	sid[2] = sid_chars[(h / 360) % 36];
	sid[3] = '\0';
}

static void cleanup_pidfile(void);

/* -------------------------------------------------------------------------
 * Shutdown
 * ---------------------------------------------------------------------- */

void __attribute__((noreturn))
ircd_shutdown(const char *reason)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, lclient_list.head)
	{
		struct Client *target_p = ptr->data;
		sendto_one(target_p, ":%s NOTICE %s :Server Terminating. %s",
			me.name, target_p->name, reason);
	}

	OP_DLINK_FOREACH(ptr, serv_list.head)
	{
		struct Client *target_p = ptr->data;
		sendto_one(target_p, ":%s ERROR :Terminated by %s",
			me.name, reason);
	}

	services_shutdown();
	geoip_destroy();
	ilog(L_MAIN, "Server Terminating. %s", reason);

	cleanup_pidfile();

	/* Unload all modules to invoke moddeinit() on each, then shut down
	 * the embedded Python interpreter so CPython releases its internal
	 * allocations (unicode intern table, type objects, dict keys, etc.).
	 *
	 * close_logfiles() is intentionally deferred until after this block so
	 * that ilog() calls from Python moddeinit() hooks and pymod_shutdown()
	 * warnings (e.g. "dispatch depth != 0 at shutdown") land in the log
	 * file rather than being silently dropped on a closed FILE*.
	 */
	{
		op_dlink_node *mptr, *mnext;
		OP_DLINK_FOREACH_SAFE(mptr, mnext, module_list.head)
		{
			struct module *mod = mptr->data;
			unload_one_module(mod->name, false);
		}
	}
	pymod_shutdown();
	mod_clear_paths();

	/* Free cache allocations: motd files, help dictionaries, emptyline. */
	free_cachefile(user_motd);
	user_motd = NULL;
	free_cachefile(oper_motd);
	oper_motd = NULL;
	if (help_dict_oper != NULL)
	{
		struct cachefile *hcf;
		op_dictionary_iter hiter;
		OP_DICTIONARY_FOREACH(hcf, &hiter, help_dict_oper)
			free_cachefile(hcf);
		op_dictionary_destroy(help_dict_oper, NULL, NULL);
		help_dict_oper = NULL;
	}
	if (help_dict_user != NULL)
	{
		struct cachefile *hcf;
		op_dictionary_iter hiter;
		OP_DICTIONARY_FOREACH(hcf, &hiter, help_dict_user)
			free_cachefile(hcf);
		op_dictionary_destroy(help_dict_user, NULL, NULL);
		help_dict_user = NULL;
	}
	if (emptyline != NULL)
	{
		op_free(emptyline->data);
		op_free(emptyline);
		emptyline = NULL;
	}

	/* Close log files last so every ilog() call above (including those from
	 * Python moddeinit() and pymod_shutdown()) is flushed and visible. */
	close_logfiles();

	exit(0);
}

/* -------------------------------------------------------------------------
 * System limits
 * ---------------------------------------------------------------------- */

static void
init_sys(void)
{
#if !defined(_WIN32) && defined(RLIMIT_NOFILE) && defined(HAVE_GETRUSAGE)
	struct rlimit limit;

	if(!getrlimit(RLIMIT_NOFILE, &limit))
	{
		if(limit.rlim_cur < limit.rlim_max)
		{
			limit.rlim_cur = limit.rlim_max;
			setrlimit(RLIMIT_NOFILE, &limit);
			getrlimit(RLIMIT_NOFILE, &limit);
		}
		maxconnections = limit.rlim_cur;
		if(maxconnections <= MAX_BUFFER)
		{
			fprintf(stderr,
				"ERROR: Shell FD limits are too low.\n"
				"ERROR: ophion reserves %d FDs, shell limits must be above this\n",
				MAX_BUFFER);
			exit(EXIT_FAILURE);
		}
		return;
	}
#endif
	maxconnections = MAXCONNECTIONS;
}

static void
setup_corefile(void)
{
#ifdef HAVE_SYS_RESOURCE_H
	struct rlimit rlim;
	if(!getrlimit(RLIMIT_CORE, &rlim))
	{
		rlim.rlim_cur = rlim.rlim_max;
		setrlimit(RLIMIT_CORE, &rlim);
	}
#endif
}

/* -------------------------------------------------------------------------
 * Daemonization
 * ---------------------------------------------------------------------- */

#ifndef _WIN32
static void
make_daemon(void)
{
	int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if(nullfd < 0)
	{
		perror("open /dev/null");
		exit(EXIT_FAILURE);
	}

	pid_t pid = fork();
	if(pid < 0)
	{
		perror("fork");
		exit(EXIT_FAILURE);
	}
	if(pid > 0)
	{
		inotice("now running in background mode from %s as pid %d ...",
			ConfigFileEntry.dpath, pid);
		exit(EXIT_SUCCESS);
	}

	/* Child: redirect stdio to /dev/null. */
	for(int fd = 0; fd <= 2; fd++)
		if(fd != nullfd)
			(void)dup2(nullfd, fd);

	if(nullfd > 2)
		close(nullfd);

	(void)setsid();
}
#endif

/* -------------------------------------------------------------------------
 * PID file management
 *
 * We use an advisory lock held for the entire process lifetime instead of
 * the traditional read-pid-then-kill(pid,0) approach.  Benefits:
 *
 *  - No TOCTOU window: the lock is acquired before daemonization and the
 *    PID is written atomically under it, so a second instance starting
 *    concurrently cannot slip through.
 *  - Automatic stale-file handling: the OS releases the lock when the
 *    process exits (including SIGKILL / crash), so the next start never
 *    needs to decide whether a PID is still alive.
 *
 * POSIX: flock(2) with LOCK_EX|LOCK_NB.  The fd is kept open for the
 *   process lifetime.  After fork() the child inherits the open-file-
 *   description (and therefore the lock); the parent's exit does not
 *   release it.  write_pidfile_locked() is called after make_daemon() so
 *   the PID written is the child's.
 *
 * Windows: CreateFile with FILE_SHARE_READ (no write sharing).  Any
 *   concurrent attempt to open the file for writing returns
 *   ERROR_SHARING_VIOLATION.  The HANDLE is held until process exit.
 * ---------------------------------------------------------------------- */

/* Path stored on first open; used by write_pidfile_locked/cleanup_pidfile
 * so callers do not need to pass it through every call site. */
static const char *pidfile_path = NULL;

#ifdef _WIN32
static HANDLE pidfile_handle = INVALID_HANDLE_VALUE;
#else
static int pidfile_fd = -1;
#endif

static void
open_pidfile_locked(const char *filename)
{
	if(filename == NULL)
		return;

#ifdef _WIN32
	pidfile_handle = CreateFileA(filename,
		GENERIC_READ | GENERIC_WRITE,
		FILE_SHARE_READ,   /* others may read but not write */
		NULL,
		OPEN_ALWAYS,
		FILE_ATTRIBUTE_NORMAL,
		NULL);

	if(pidfile_handle == INVALID_HANDLE_VALUE)
	{
		DWORD err = GetLastError();
		if(err == ERROR_SHARING_VIOLATION)
		{
			/* Re-open for reading to retrieve the incumbent PID. */
			char buf[32] = {0};
			HANDLE rh = CreateFileA(filename,
				GENERIC_READ,
				FILE_SHARE_READ | FILE_SHARE_WRITE,
				NULL, OPEN_EXISTING,
				FILE_ATTRIBUTE_NORMAL, NULL);
			if(rh != INVALID_HANDLE_VALUE)
			{
				DWORD nr;
				if(ReadFile(rh, buf, sizeof(buf) - 1, &nr, NULL) && nr > 0)
					buf[strcspn(buf, "\n")] = '\0';
				CloseHandle(rh);
			}
			fprintf(stderr, "ircd: daemon is already running (pid %s)\n",
				buf[0] ? buf : "unknown");
		}
		else
		{
			fprintf(stderr, "ircd: cannot open pid file %s: error %lu\n",
				filename, (unsigned long)err);
		}
		exit(EXIT_FAILURE);
	}
#else
	pidfile_fd = open(filename, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if(pidfile_fd < 0)
	{
		fprintf(stderr, "ircd: cannot open pid file %s: %s\n",
			filename, strerror(errno));
		exit(EXIT_FAILURE);
	}

	if(flock(pidfile_fd, LOCK_EX | LOCK_NB) < 0)
	{
		if(errno == EWOULDBLOCK)
		{
			/* Read the incumbent PID for the diagnostic message. */
			char buf[32] = {0};
			ssize_t nr = read(pidfile_fd, buf, sizeof(buf) - 1);
			if(nr > 0)
				buf[nr] = '\0';
			buf[strcspn(buf, "\n")] = '\0';
			fprintf(stderr, "ircd: daemon is already running (pid %s)\n",
				buf[0] ? buf : "unknown");
		}
		else
		{
			fprintf(stderr, "ircd: flock(%s): %s\n", filename, strerror(errno));
		}
		exit(EXIT_FAILURE);
	}
	/* Lock acquired.  The fd is left open; flock is released automatically
	 * when the process exits (even via SIGKILL). */
#endif

	/* Set only after the lock is held so it doubles as an "open" flag. */
	pidfile_path = filename;
}

/* Called after daemonization so that the PID written is the child's. */
static void
write_pidfile_locked(void)
{
	char buf[32];

	if(pidfile_path == NULL)
		return;

#ifndef _WIN32
	/*
	 * op_lib_init() → op_fdlist_init(closeall=1) → op_close_all() closes
	 * every fd from 3 to maxconnections, which silently closes the fd we
	 * opened in open_pidfile_locked().  Detect the stale descriptor via
	 * fcntl and re-open/re-lock before writing.
	 */
	struct stat pidfile_st;
	if(pidfile_fd < 0 || fcntl(pidfile_fd, F_GETFD) < 0 ||
	   fstat(pidfile_fd, &pidfile_st) < 0 || !S_ISREG(pidfile_st.st_mode))
	{
		int newfd = open(pidfile_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
		if(newfd < 0)
		{
			ilog(L_MAIN, "Error re-opening pid file %s: %s",
			     pidfile_path, strerror(errno));
			return;
		}
		if(flock(newfd, LOCK_EX | LOCK_NB) < 0)
		{
			ilog(L_MAIN, "Error locking pid file %s: %s",
			     pidfile_path, strerror(errno));
			close(newfd);
			return;
		}
		pidfile_fd = newfd;
	}
#endif

#ifdef _WIN32
	unsigned pid = (unsigned)GetCurrentProcessId();
#else
	unsigned pid = (unsigned)getpid();
#endif
	int len = snprintf(buf, sizeof(buf), "%u\n", pid);

#ifdef _WIN32
	DWORD written;
	if(SetFilePointer(pidfile_handle, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER ||
	   !SetEndOfFile(pidfile_handle) ||
	   !WriteFile(pidfile_handle, buf, (DWORD)len, &written, NULL) ||
	   (int)written != len)
		ilog(L_MAIN, "Error writing pid file %s: error %lu",
			pidfile_path, (unsigned long)GetLastError());
#else
	if(lseek(pidfile_fd, 0, SEEK_SET) < 0 ||
	   ftruncate(pidfile_fd, 0) < 0 ||
	   write(pidfile_fd, buf, len) != (ssize_t)len)
		ilog(L_MAIN, "Error writing pid file %s: %s", pidfile_path, strerror(errno));
#endif
}

static void
cleanup_pidfile(void)
{
	if(pidfile_path == NULL)
		return;

#ifdef _WIN32
	if(pidfile_handle != INVALID_HANDLE_VALUE)
	{
		CloseHandle(pidfile_handle);
		pidfile_handle = INVALID_HANDLE_VALUE;
	}
#else
	if(pidfile_fd >= 0)
	{
		close(pidfile_fd);
		pidfile_fd = -1;
	}
#endif
	unlink(pidfile_path);
	pidfile_path = NULL;
}

/* -------------------------------------------------------------------------
 * libop callbacks
 * ---------------------------------------------------------------------- */

static void
ircd_log_cb(const char *str)
{
	ilog(L_MAIN, "libop reports: %s", str);
}

static void
ircd_restart_cb(const char *str)
{
	inotice("libop restart callback: %s", str);
	restart(str);
}

static void __attribute__((noreturn))
ircd_die_cb(const char *str)
{
	if(str != NULL)
	{
		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			"libop fatal error — aborting: %s", str);
		inotice("libop fatal error — aborting: %s", str);
	}
	else
	{
		inotice("libop fatal error — aborting");
	}

	cleanup_pidfile();

	exit(EXIT_FAILURE);
}

/* -------------------------------------------------------------------------
 * PRNG seeding
 * ---------------------------------------------------------------------- */

static void
seed_with_clock(void)
{
	op_set_time();
	const struct timeval *tv = op_current_time_tv();
	srand((unsigned int)(tv->tv_sec ^ (tv->tv_usec | ((unsigned int)getpid() << 20))));
}

static void
seed_random(void *unused)
{
	(void)unused;
	unsigned int seed;

	/* op_get_random() returns 1 on success, 0 on failure. */
	if(op_get_random(&seed, sizeof(seed)) == 1)
	{
		srand(seed);
		return;
	}

	seed_with_clock();
}

/* -------------------------------------------------------------------------
 * Signal-driven rehash
 * ---------------------------------------------------------------------- */

static void
check_rehash(void *unused)
{
	(void)unused;

	if(dorehash)
	{
		rehash(true);
		dorehash = false;
	}

	if(dorehashbans)
	{
		rehash_bans();
		dorehashbans = false;
	}

	if(doremotd)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Got signal SIGUSR1, reloading ircd motd file");
		cache_user_motd();
		doremotd = false;
	}

	if(do_shutdown)
		ircd_shutdown("Received SIGTERM");
}

/* -------------------------------------------------------------------------
 * Global set-options initialization
 * ---------------------------------------------------------------------- */

static void
initialize_global_set_options(void)
{
	memset(&GlobalSetOptions, 0, sizeof(GlobalSetOptions));

	/* All built-in feature flags default to enabled.
	 * A features {} block in ircd.conf can disable individual ones.
	 * This must be called before read_conf_files(). */
	ConfigFeatures = (struct config_features_entry){
		.channel_nocolour = 1,
		.channel_noctcp   = 1,
		.channel_operonly = 1,
		.channel_sslonly  = 1,
		.umode_callerid   = 1,
		.umode_regonlymsg = 1,
		.umode_noctcp     = 1,
		.extban_account   = 1,
		.extban_ssl       = 1,
		.extban_oper      = 1,
		.extban_realname  = 1,
		.extban_server    = 1,
		.extban_hostmask  = 1,
		.extban_extgecos  = 1,
		.extban_usermode  = 1,
		.extban_group     = 1,
		.extban_canjoin   = 1,
		.extban_channel   = 1,
		.extban_combi     = 1,
		.extban_timed     = 1,
	};

	GlobalSetOptions.maxclients = ServerInfo.default_max_clients;
	if(GlobalSetOptions.maxclients > (maxconnections - MAX_BUFFER) ||
	   GlobalSetOptions.maxclients <= 0)
		GlobalSetOptions.maxclients = maxconnections - MAX_BUFFER;

	GlobalSetOptions.autoconn  = 1;
	GlobalSetOptions.spam_time = MIN_JOIN_LEAVE_TIME;
	GlobalSetOptions.spam_num  = MAX_JOIN_LEAVE_COUNT;
	GlobalSetOptions.floodcount = ConfigFileEntry.default_floodcount;

	op_strlcpy(GlobalSetOptions.operstring,
		ConfigFileEntry.default_operstring,
		sizeof(GlobalSetOptions.operstring));
	op_strlcpy(GlobalSetOptions.adminstring,
		ConfigFileEntry.default_adminstring,
		sizeof(GlobalSetOptions.adminstring));
}

/* -------------------------------------------------------------------------
 * Windows path relocation
 * ---------------------------------------------------------------------- */

#ifdef _WIN32
static void
relocate_paths(void)
{
	char prefix[PATH_MAX], workbuf[PATH_MAX];

	op_strlcpy(prefix, op_path_to_self(), sizeof(prefix));
	ircd_paths[IRCD_PATH_IRCD_EXEC] = op_strdup(prefix);

	if(strstr(prefix, ".libs") != NULL)
		return;

	char *p = strrchr(prefix, OP_PATH_SEPARATOR);
	if(op_unlikely(p == NULL)) return;
	*p = '\0';

	p = strrchr(prefix, OP_PATH_SEPARATOR);
	if(op_unlikely(p == NULL)) return;
	*p = '\0';

	ircd_paths[IRCD_PATH_PREFIX] = op_strdup(prefix);

	static const struct { int idx; const char *fmt; } path_map[] = {
		{ IRCD_PATH_MODULES,         "%s%cmodules"                          },
		{ IRCD_PATH_AUTOLOAD_MODULES,"%s%cmodules%cautoload"                },
		{ IRCD_PATH_ETC,             "%s%cetc"                              },
		{ IRCD_PATH_LOG,             "%s%clog"                              },
		{ IRCD_PATH_USERHELP,        "%s%chelp%cusers"                      },
		{ IRCD_PATH_OPERHELP,        "%s%chelp%copers"                      },
		{ IRCD_PATH_IRCD_CONF,       "%s%cetc%circd.conf"                   },
		{ IRCD_PATH_IRCD_MOTD,       "%s%cetc%circd.motd"                   },
		{ IRCD_PATH_IRCD_OMOTD,      "%s%cetc%copers.motd"                  },
		{ IRCD_PATH_BANDB,           "%s%cetc%cban.db"                      },
		{ IRCD_PATH_IRCD_PID,        "%s%cetc%circd.pid"                    },
		{ IRCD_PATH_IRCD_LOG,        "%s%clogs%circd.log"                   },
		{ IRCD_PATH_PYTHON_MODULES,  "%s%cmodules%cpython"                  },
		{ IRCD_PATH_BIN,             "%s%cbin"                               },
	};

	for(size_t i = 0; i < sizeof(path_map)/sizeof(path_map[0]); i++)
	{
		snprintf(workbuf, sizeof(workbuf), path_map[i].fmt,
			prefix, OP_PATH_SEPARATOR, OP_PATH_SEPARATOR, OP_PATH_SEPARATOR);
		ircd_paths[path_map[i].idx] = op_strdup(workbuf);
	}
	ircd_paths[IRCD_PATH_LIBEXEC] = op_strdup(ircd_paths[IRCD_PATH_BIN]);

	inotice("runtime paths:");
	for(int i = 0; i < IRCD_PATH_COUNT; i++)
		inotice("  %s: %s", ircd_pathnames[i], ircd_paths[i]);
}
#endif /* _WIN32 */

/* -------------------------------------------------------------------------
 * Command-line options
 * ---------------------------------------------------------------------- */

static bool printVersion = false;

struct lgetopt myopts[] = {
	{"configfile",  &ConfigFileEntry.configfile,  STRING, "File to use for ircd.conf"},
	{"logfile",     &logFileName,                 STRING, "File to use for ircd.log"},
	{"pidfile",     &pidFileName,                 STRING, "File to use for process ID"},
	{"foreground",  &server_state_foreground,     YESNO,  "Run in foreground (don't detach)"},
	{"version",     &printVersion,                YESNO,  "Print version and exit"},
	{"conftest",    &testing_conf,                YESNO,  "Test the configuration files and exit"},
	{"help",        NULL,                         USAGE,  "Print this text"},
	{NULL, NULL, STRING, NULL},
};

/* -------------------------------------------------------------------------
 * Entry point
 * ---------------------------------------------------------------------- */

int
ophion_main(int argc, char * const argv[])
{
#ifndef _WIN32
	if(geteuid() == 0)
	{
		fprintf(stderr, "ERROR: Do not run ophion as root.\n");
		return -1;
	}
#endif

#ifdef _WIN32
	relocate_paths();
#endif

	logFileName = ircd_paths[IRCD_PATH_IRCD_LOG];
	pidFileName = ircd_paths[IRCD_PATH_IRCD_PID];

	ConfigFileEntry.dpath         = ircd_paths[IRCD_PATH_PREFIX];
	ConfigFileEntry.configfile    = ircd_paths[IRCD_PATH_IRCD_CONF];
	ConfigFileEntry.connect_timeout = 10;

	init_sys();
	umask(077);

	myargv = argv;
	parseargs(&argc, &argv, myopts);

	if(chdir(ConfigFileEntry.dpath))
	{
		fprintf(stderr, "Unable to chdir to %s: %s\n",
			ConfigFileEntry.dpath, strerror(errno));
		exit(EXIT_FAILURE);
	}

	op_set_time();
	setup_corefile();

	/* --- Early subsystem boot --- */
	init_operhash();
	account_init();

	/* File-scope globals are BSS-initialized to zero; wire up the
	 * one non-zero linkage and add the server itself to the client list. */
	me.localClient = &meLocalUser;
	op_dlinkAddTail(&me, &me.node, &global_client_list);

	if(printVersion)
	{
		printf("ircd: version %s(%s)\n", ircd_version, serno);
#ifdef CUSTOM_BRANDING
		printf("ircd: based on %s-%s\n", PACKAGE_NAME, PACKAGE_VERSION);
#endif
		printf("ircd: %s\n", op_lib_version());
		exit(EXIT_SUCCESS);
	}

	setup_signals();

	if(testing_conf)
		server_state_foreground = true;

#ifndef _WIN32
	/* Ensure fd 0, 1, 2 are open before we do anything else. */
	{
		int fd;
		do { fd = open("/dev/null", O_RDWR); } while(fd < 2 && fd != -1);
		if(fd > 2) close(fd);
		else if(fd == -1) exit(1);
	}
#endif

	if(!testing_conf)
	{
		open_pidfile_locked(pidFileName);
		inotice("starting %s ...", ircd_version);
		inotice("%s", op_lib_version());
#ifndef _WIN32
		if(!server_state_foreground)
			make_daemon();
#endif
	}

	/* --- Core library initialization --- */
	op_lib_init(ircd_log_cb, ircd_restart_cb, ircd_die_cb,
		!server_state_foreground, maxconnections,
		DNODE_HEAP_SIZE, FD_HEAP_SIZE);
	op_linebuf_init(LINEBUF_HEAP_SIZE);
	op_sendbuf_init(128);

	{
		/* Log I/O backend and compiled-in optional features. */
		char features[128] = "";
#ifdef HAVE_LIBZSTD
		op_strlcat(features, " zstd",    sizeof(features));
#endif
#ifdef HAVE_LIBSCTP
		op_strlcat(features, " sctp",    sizeof(features));
#endif
#ifdef HAVE_LIBZ
		op_strlcat(features, " zlib",    sizeof(features));
#endif
#ifdef HAVE_WOLFSSL
		op_strlcat(features, " wolfssl", sizeof(features));
#endif
		inotice("I/O backend: %s | optional features:%s",
			op_get_iotype(),
			features[0] ? features : " (none)");
	}

	op_init_prng(NULL, OP_PRNG_DEFAULT);
	seed_random(NULL);

	/* --- IRC subsystem initialization --- */
	init_builtin_capabs();
	default_server_capabs = CAP_MASK;

	init_hook();
	init_main_logfile();
	newconf_init();
	init_s_conf();
	init_s_newconf();
	init_hash();
	clear_scache_hash_table();
	init_host_hash();
	clear_hash_parse();
	init_client();
	init_channels();
	initclass();
	whowas_init();
	init_reject();
	init_cache();
	init_monitor();

	chmode_init();
	extban_init();
	chm_builtin_init();
	um_builtin_init();
	construct_cflags_strings();

	init_authd();
	init_dns();
	init_modules();

	privilegeset_set_new("default", "", 0);

	/* --- Configuration load --- */
	if(testing_conf)
		fprintf(stderr, "\nBeginning config test\n");

	read_conf_files(true);
	geoip_init();
	load_all_modules(1);
	load_core_modules(1);
	init_isupport();

	if(!bans_db_init())
	{
		ilog(L_MAIN, "Failed to open ban database — aborting");
		exit(1);
	}

	/* --- External process helpers --- */
	init_ssld();
	init_wsockd();
	init_discordproc();
	start_discord_bridge();

	rehash_bans();
	initialize_global_set_options();

	/* --- Server identity --- */
	if(ServerInfo.name == NULL)
	{
		ierror("no server name specified in serverinfo block.");
		return -1;
	}
	op_strlcpy(me.name, ServerInfo.name, sizeof(me.name));

	if(ServerInfo.sid[0] == '\0')
	{
		generate_sid_from_name(me.name, ServerInfo.sid);
		inotice("no sid in serverinfo{} — auto-generated %s from server name"
			" (set sid = \"%.3s\"; to silence this notice)",
			ServerInfo.sid, ServerInfo.sid);
	}
	op_strlcpy(me.id, ServerInfo.sid, sizeof(me.id));
	init_uid();

	if(ServerInfo.description == NULL)
	{
		ierror("no server description specified in serverinfo block.");
		return -3;
	}
	op_strlcpy(me.info, ServerInfo.description, sizeof(me.info));

	if(ServerInfo.ssl_cert != NULL)
	{
		ircd_ssl_ok = op_setup_ssl_server(
			ServerInfo.ssl_cert,
			ServerInfo.ssl_private_key,
			ServerInfo.ssl_dh_params,
			ServerInfo.ssl_cipher_list,
			ServerInfo.ssl_client_cert);

		if(!ircd_ssl_ok)
			ilog(L_MAIN, "WARNING: Unable to setup SSL.");
	}

	me.from    = &me;
	me.servptr = &me;
	SetMe(&me);
	make_server(&me);
	startup_time = op_current_time();
	add_to_client_hash(me.name, &me);
	add_to_id_hash(me.id, &me);
	me.serv->nameinfo = scache_connect(me.name, me.info, 0);
	op_dlinkAddAlloc(&me, &global_serv_list);

	construct_umodebuf();

	if(testing_conf)
	{
		fprintf(stderr, "\nConfig testing complete.\n");
		fflush(stderr);
		return 0;
	}

	/* --- Final startup --- */
	check_class();
	write_pidfile_locked();
	load_help();
	open_logfiles();
	services_init();
	configure_authd();
	iplist_fetch_all();

	ilog(L_MAIN, "Server Ready");

	op_event_addish("try_connections",         try_connections, NULL, STARTUP_CONNECTIONS_TIME);
	op_event_addonce("try_connections_startup", try_connections, NULL, 2);
	op_event_add("check_rehash",               check_rehash,    NULL, 3);
	op_event_addish("reseed_srand",            seed_random,     NULL, 300);
	op_event_add("check_loop_lag",             check_loop_lag,  NULL, 1);

	if(server_state_foreground)
		inotice("now running in foreground mode from %s as pid %d ...",
			ConfigFileEntry.dpath, getpid());

	op_lib_loop(0);
	return 0;
}
