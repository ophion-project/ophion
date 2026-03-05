/*
 *  ircd-ratbox: A slightly useful ircd.
 *  stdinc.h: Pull in all of the necessary system headers
 *
 *  Copyright (C) 2002 Aaron Sethman <androsyn@ratbox.org>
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
 *
 */

#include "op_lib.h"
#include "ircd_defs.h"  /* Needed for some reasons here -- dwr */

/* AIX requires this to be the first thing in the file.  */
#ifdef __GNUC__
#undef alloca
#define alloca __builtin_alloca
#else
# ifdef _MSC_VER
#  include <malloc.h>
#  define alloca _alloca
# else
#  if HAVE_ALLOCA_H
#   include <alloca.h>
#  else
#   ifdef _AIX
 #pragma alloca
#   else
#    ifndef alloca /* predefined by HP cc +Olibcalls */
char *alloca ();
#    endif
#   endif
#  endif
# endif
#endif


#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef STRING_WITH_STRINGS
# include <string.h>
# include <strings.h>
#else
# ifdef HAVE_STRING_H
#  include <string.h>
# else
#  ifdef HAVE_STRINGS_H
#   include <strings.h>
#  endif
# endif
#endif


#ifdef HAVE_STDDEF_H
#include <stddef.h>
#endif


#ifdef HAVE_STDBOOL_H
# include <stdbool.h>
#elif !defined(__bool_true_false_are_defined)
# ifndef HAVE__BOOL
#  ifdef __cplusplus
typedef bool _Bool;
#  else
#   define _Bool signed char
#  endif
# endif
# define bool _Bool
# define false 0
# define true 1
# define __bool_true_false_are_defined 1
#endif


#include <stdio.h>
#include <assert.h>
#include <stdio.h>
#include <time.h>
#include <stdarg.h>
#include <signal.h>
#include <ctype.h>

#include <limits.h>

#ifdef _WIN32
/*
 * Native Windows build (MSVC or Clang-CL).
 * Include Win32 system headers directly — no POSIX emulation wrappers.
 * op_lib.h (pulled in via op_lib.h -> libop-config.h chain) provides
 * the missing POSIX types (ssize_t, mode_t, pid_t, uid_t, gid_t) and
 * suppresses GCC __attribute__ on MSVC.
 */
# include <winsock2.h>   /* MUST come before windows.h to avoid ws1/ws2 conflicts */
# include <ws2tcpip.h>
# include <windows.h>
# include <direct.h>     /* _chdir, _getcwd, _mkdir */
# include <io.h>         /* _access, _open, _close, _read, _write, _findfirst */
# include <process.h>    /* _getpid, _beginthread */
# include <sys/types.h>
# include <sys/stat.h>
#else
/* POSIX / Unix build — include all the standard system headers. */
# include <unistd.h>
# include <dirent.h>
# include <fcntl.h>
# include <sys/time.h>
# include <sys/file.h>
# include <sys/param.h>
# include <sys/types.h>
# ifdef HAVE_GETRUSAGE
#  include <sys/resource.h>
# endif
# include <sys/stat.h>
# ifdef HAVE_WRITEV
#  include <sys/uio.h>
# endif
#endif /* _WIN32 */

#include <errno.h>

#if defined(__INTEL_COMPILER) || defined(__GNUC__)
# ifdef __unused
#  undef __unused
# endif
# ifdef __printf
#  undef __printf
# endif
# ifdef __noreturn
#  undef __noreturn
# endif

# define __unused __attribute__((__unused__))
# define __printf(x) __attribute__((__format__ (__printf__, x, x + 1)))
# define __noreturn __attribute__((__noreturn__))
#else
# define __unused
# define __printf
# define __noreturn
#endif



/* LOCAL_COPY: make a mutable on-stack copy of a string.
 * Capped at BUFSIZE to bound the alloca so an oversized string cannot
 * exhaust the stack.  Callers must not rely on truncation; inputs should
 * always be < BUFSIZE (enforced by the message parser). */
#ifdef strdupa
# define LOCAL_COPY(s) strdupa(s)
#else
# if defined(__INTEL_COMPILER) || defined(__GNUC__)
#  define LOCAL_COPY(s) __extension__({                          \
        const char *_lc_p = (const char *)(s);                  \
        size_t _lc_len = strnlen(_lc_p, BUFSIZE);               \
        char *_lc_s = alloca(_lc_len + 1);                       \
        memcpy(_lc_s, _lc_p, _lc_len);                          \
        _lc_s[_lc_len] = '\0';                                   \
        _lc_s;                                                   \
    })
# else
/* Fallback for non-GCC/non-Intel: alloca bounded to BUFSIZE, null-terminated.
 * memset zeroes the first byte, strncat appends at most BUFSIZE-1 chars +
 * one NUL, keeping the total within the allocated BUFSIZE bytes. */
#  define LOCAL_COPY(s) strncat(memset(alloca(BUFSIZE), 0, 1), (s), BUFSIZE - 1)
# endif /* defined(__INTEL_COMPILER) || defined(__GNUC__) */
#endif /* strdupa */
