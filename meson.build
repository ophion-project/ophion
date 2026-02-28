project('ophion', 'c',
  version : '0.9',
  license : 'GPL-2.0-or-later',
  meson_version : '>=0.59',
  default_options : ['c_std=gnu11'])

cc = meson.get_compiler('c')

# configuration_data must be declared before any cdata.set() calls below.
cdata = configuration_data()

# libdl
libdl_lib = cc.find_library('dl', has_headers: ['dlfcn.h'], required: false)
if libdl_lib.found()
  libdl_deps = [libdl_lib]
else
  libdl_deps = []
endif
libdl_dep = declare_dependency(dependencies: libdl_deps)

# liburing (io_uring backend)
# Try pkg-config/cmake first; fall back to manual header+library detection
# (some distros like Arch ship liburing without a pkg-config file).
# Pass -Dio-uring=disabled to skip even when liburing is installed.
_opt_uring = get_option('io-uring')
liburing_dep = dependency('liburing', required: _opt_uring)
if not liburing_dep.found() and _opt_uring.allowed()
  _uring_lib = cc.find_library('uring', required: false)
  if _uring_lib.found() and cc.has_header('liburing.h')
    liburing_dep = declare_dependency(dependencies: _uring_lib)
  endif
endif
if liburing_dep.found()
  cdata.set('HAVE_LIBURING', true)
endif

# librt
librt_lib = cc.find_library('rt', has_headers: ['signal.h', 'time.h'], required: false)
if librt_lib.found()
  librt_deps = [librt_lib]
else
  librt_deps = []
endif
librt_dep = declare_dependency(dependencies: librt_deps)

# flex / bison
flex = find_program('flex', required: true)
bison = find_program('bison', required: true)

flex_gen = generator(flex,
  output: '@PLAINNAME@.y.c',
  arguments: ['-o', '@OUTPUT@', '@INPUT@'])

bison_gen = generator(bison,
  output: ['@BASENAME@.c', '@BASENAME@.h'],
  arguments: ['@INPUT@', '--defines=@OUTPUT1@', '--output=@OUTPUT0@'])

# TLS: wolfSSL is the sole TLS provider.  It exposes an OpenSSL-compatible
# API so the existing openssl.c backend is reused as-is.
wolfssl_dep = dependency('wolfssl', required: true)

cdata.set('HAVE_WOLFSSL', true)
cdata.set('HAVE_OPENSSL', true)   # openssl.c compiled via wolfSSL compat layer
cdata.set('HAVE_LIBCRYPTO', true)

# Expose wolfSSL's compat headers as <openssl/...> and ensure wolfssl/options.h
# is force-included before any compat header so OPENSSL_EXTRA et al. are set.
#
# Locate the wolfSSL include directory.  Prefer the value reported by
# pkg-config; fall back to probing standard prefixes so that installations
# without a .pc file (e.g. manually built wolfSSL on Arch/Gentoo) still work.
_wolfssl_pc_inc = run_command('pkg-config', '--variable=includedir', 'wolfssl',
  check: false)
if _wolfssl_pc_inc.returncode() == 0 and _wolfssl_pc_inc.stdout().strip() != ''
  wolfssl_inc = _wolfssl_pc_inc.stdout().strip()
else
  wolfssl_inc = ''
  foreach _d : ['/usr/include', '/usr/local/include', '/opt/local/include',
                '/opt/homebrew/include']
    if run_command('test', '-f', _d / 'wolfssl' / 'options.h',
                   check: false).returncode() == 0
      wolfssl_inc = _d
      break
    endif
  endforeach
  if wolfssl_inc == ''
    error('Cannot locate wolfSSL include directory. ' +
          'Install wolfssl with headers (libwolfssl-dev / wolfssl / wolfssl-devel).')
  endif
endif
add_project_arguments('-I' + wolfssl_inc / 'wolfssl', language: 'c')
add_project_arguments('-include', 'wolfssl/options.h', language: 'c')

# wolfssl must be compiled with --enable-opensslall (which implies
# --enable-opensslextra) for the OpenSSL compatibility layer to expose
# SSL_CTX, X509, RSA, DH and all the functions openssl.c uses.
# Two checks are performed:
#   1. Header check  — OPENSSL_EXTRA macro is defined (compile-time).
#   2. Link-time check — representative compat functions actually exist in
#      the installed libwolfssl.so (the header check alone is insufficient
#      because some packaged wolfssl builds define OPENSSL_EXTRA in the
#      headers while omitting the corresponding functions from the library).
_wolfssl_check_args   = ['-I' + wolfssl_inc / 'wolfssl']
_wolfssl_check_prefix = '''
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
'''

if not cc.compiles(
    '''#include <wolfssl/options.h>
       #ifndef OPENSSL_EXTRA
       #error wolfssl missing OPENSSL_EXTRA
       #endif''',
    args: _wolfssl_check_args,
    name: 'wolfssl built with OPENSSL_EXTRA')
  error('wolfssl was built without --enable-opensslextra.\n' +
        'Rebuild wolfssl from source:\n' +
        '  ./configure --enable-opensslall && make && sudo make install\n' +
        'On Arch Linux the AUR "wolfssl" package omits this flag; build from source or ' +
        'use a custom PKGBUILD that adds --enable-opensslall.')
endif

# Link-time checks: these functions must be present in the installed library.
# SSL_do_handshake → wolfSSL_SSL_do_handshake (needs --enable-opensslall)
# ERR_get_error    → wolfSSL_ERR_get_error    (needs OPENSSL_EXTRA)
# EVP_sha256       → wolfSSL_EVP_sha256       (needs OPENSSL_EXTRA)
foreach _wssl_fn : ['SSL_do_handshake', 'ERR_get_error', 'EVP_sha256']
  if not cc.has_function(_wssl_fn,
      prefix: _wolfssl_check_prefix,
      args:   _wolfssl_check_args,
      dependencies: wolfssl_dep)
    error('wolfssl library is missing \'' + _wssl_fn + '\' (wolfSSL_' + _wssl_fn + ').\n' +
          'The installed libwolfssl.so was not built with full OpenSSL compatibility.\n' +
          'Rebuild wolfssl from source with:\n' +
          '  ./configure --enable-opensslall && make && sudo make install\n' +
          'On Arch Linux: use a custom PKGBUILD that adds --enable-opensslall ' +
          '(the AUR package omits it).')
  endif
endforeach

libssl_dep = wolfssl_dep

# sqlite3 — required by ircd (services_db.c and bans_db.c).
# Try pkg-config first; fall back to direct library+header probe for distros
# (e.g. Alpine, some Gentoo configs) that don't ship a sqlite3.pc file.
sqlite3_dep = dependency('sqlite3', required: false)
if not sqlite3_dep.found()
  _sqlite3_lib = cc.find_library('sqlite3', has_headers: ['sqlite3.h'],
                                 required: false)
  if _sqlite3_lib.found()
    sqlite3_dep = _sqlite3_lib
  endif
endif
if not sqlite3_dep.found()
  error('sqlite3 not found. Install libsqlite3-dev (apt) / sqlite-devel (dnf) / sqlite (pacman) / sqlite-dev (apk).')
endif

# hyperscan — optional; enables the compiled-pattern filter extension.
# Try pkg-config; fall back to direct library probe (library name is 'hs',
# header is 'hs/hs.h' on most distros).
hyperscan_dep = dependency('hyperscan', required: false)
if not hyperscan_dep.found()
  _hs_lib = cc.find_library('hs', required: false)
  if _hs_lib.found() and cc.has_header('hs/hs.h')
    hyperscan_dep = _hs_lib
  endif
endif
if hyperscan_dep.found()
  cdata.set('HAVE_HYPERSCAN', true)
endif

# zstd — optional; enables CAP_ZSTD server-link compression.
# Try pkg-config; fall back to direct library probe (header is 'zstd.h').
libzstd_dep = dependency('libzstd', required: false)
if not libzstd_dep.found()
  _zstd_lib = cc.find_library('zstd', required: false)
  if _zstd_lib.found() and cc.has_header('zstd.h')
    libzstd_dep = _zstd_lib
  endif
endif
if libzstd_dep.found()
  cdata.set('HAVE_LIBZSTD', true)
endif

# Python 3 — optional; enables Python module support (pymod.c).
# Pass -Dpython=disabled to skip even when Python 3 dev headers are present.
_opt_python = get_option('python')
python_found = false
python_dep = []
if _opt_python.allowed()
  _python3 = import('python').find_installation('python3', required: false)
  if _python3.found()
    _python_dep = _python3.dependency(embed: true, required: false)
    if _python_dep.found()
      python_dep = [_python_dep]
      python_found = true
      cdata.set('HAVE_PYTHON3', true)
    endif
  endif
endif

# branding
cdata.set_quoted('BRANDING_NAME', meson.project_name())
cdata.set_quoted('BRANDING_VERSION', meson.project_version())

# nicklen / topiclen / whowas size
max_nicklen = get_option('nicklen')
max_topiclen = get_option('topiclen')
max_nickname_history_length = get_option('whowas-history-length')

cdata.set('NICKLEN', max_nicklen)
cdata.set('TOPICLEN', max_topiclen)
cdata.set('NICKNAMEHISTORYLENGTH', max_nickname_history_length)

# heap sizes
small_heap_size = 256
medium_heap_size = 1024
large_heap_size = 4096
huge_heap_size = 8192
jumbo_heap_size = 32768

small_heaps = ['PCLIENT_HEAP_SIZE', 'ND_HEAP_SIZE', 'CONFITEM_HEAP_SIZE', 'AWAY_HEAP_SIZE']
medium_heaps = ['LCLIENT_HEAP_SIZE', 'MONITOR_HEAP_SIZE', 'FD_HEAP_SIZE']
large_heaps = ['BAN_HEAP_SIZE', 'TOPIC_HEAP_SIZE', 'LINEBUF_HEAP_SIZE']
huge_heaps = ['CHANNEL_HEAP_SIZE', 'CLIENT_HEAP_SIZE', 'USER_HEAP_SIZE', 'DNODE_HEAP_SIZE']
jumbo_heaps = ['MEMBER_HEAP_SIZE']

heaps = [
  [small_heaps, small_heap_size],
  [medium_heaps, medium_heap_size],
  [large_heaps, large_heap_size],
  [huge_heaps, huge_heap_size],
  [jumbo_heaps, jumbo_heap_size]
]

foreach heap : heaps
  foreach heap_item : heap.get(0)
    cdata.set(heap_item, heap.get(1))
  endforeach
endforeach

# functions
check_functions = [
  ['HAVE_SNPRINTF', 'snprintf', 'stdio.h'],
  ['HAVE_VSNPRINTF', 'vsnprintf', 'stdio.h'],
  ['HAVE_SOCKETPAIR', 'socketpair', 'sys/socket.h'],
  ['HAVE_GETTIMEOFDAY', 'gettimeofday', 'sys/time.h'],
  ['HAVE_WRITEV', 'writev', 'sys/uio.h'],
  ['HAVE_SENDMSG', 'sendmsg', 'sys/socket.h'],
  ['HAVE_GMTIME_R', 'gmtime_r', 'time.h'],
  ['HAVE_STRTOK_R', 'strtok_r', 'string.h'],
  ['HAVE_USLEEP', 'usleep', 'unistd.h'],
  ['HAVE_NANOSLEEP', 'nanosleep', 'time.h'],
  ['HAVE_CLOCK_NANOSLEEP', 'clock_nanosleep', 'time.h'],
  ['HAVE_POSIX_SPAWN', 'posix_spawn', 'spawn.h'],
  ['HAVE_GETEXECNAME', 'getexecname', 'stdlib.h'],
  ['HAVE_STRLCAT', 'strlcat', 'string.h'],
  ['HAVE_STRLCPY', 'strlcpy', 'string.h'],
  ['HAVE_STRNDUP', 'strndup', 'string.h'],
  ['HAVE_STRNLEN', 'strnlen', 'string.h'],
  ['HAVE_STRCASESTR', 'strcasestr', 'string.h'],
  ['HAVE_STRCASECMP', 'strcasecmp', 'string.h'],
  ['HAVE_STRNCASECMP', 'strncasecmp', 'string.h'],
  ['HAVE_FSTAT', 'fstat', 'sys/stat.h'],
  ['HAVE_SIGNALFD', 'signalfd', 'sys/signalfd.h'],
  ['HAVE_SELECT', 'select', 'sys/select.h'],
  ['HAVE_POLL', 'poll', 'poll.h'],
  ['HAVE_KEVENT', 'kevent', 'sys/event.h'],
  ['HAVE_PORT_CREATE', 'port_create', 'port.h'],
  ['HAVE_EPOLL_CTL', 'epoll_ctl', 'sys/epoll.h'],
  ['HAVE_ARC4RANDOM', 'arc4random', 'stdlib.h'],
  ['HAVE_ARC4RANDOM_BUF', 'arc4random_buf', 'stdlib.h'],
  ['HAVE_GETRANDOM', 'getrandom', 'sys/random.h'],
  ['HAVE_GETENTROPY', 'getentropy', 'unistd.h'],
  ['HAVE_GETRUSAGE', 'getrusage', 'sys/resource.h'],
  ['HAVE_TIMERFD_CREATE', 'timerfd_create', 'sys/timerfd.h'],
  ['HAVE_CLOCK_GETTIME', 'clock_gettime', 'time.h'],
]

foreach f : check_functions
  if cc.has_function(f.get(1), prefix : '#include <' + f.get(2) + '>') and cc.has_header_symbol(f.get(2), f.get(1))
    cdata.set(f.get(0), 1)
  endif
endforeach

# GNU-extension functions that require _GNU_SOURCE to be visible in headers.
# Checked separately with an explicit prefix so they're found on Linux.
gnu_ext_functions = [
  ['HAVE_ACCEPT4', 'accept4', 'sys/socket.h'],
  ['HAVE_PIPE2',   'pipe2',   'unistd.h'],
]
foreach f : gnu_ext_functions
  if cc.has_function(f.get(1),
       prefix : '#define _GNU_SOURCE 1\n#include <' + f.get(2) + '>')
    cdata.set(f.get(0), 1)
  endif
endforeach

# Socket constants checked as header symbols (not functions).
if cc.has_header_symbol('sys/socket.h', 'SO_NOSIGPIPE')
  cdata.set('HAVE_SO_NOSIGPIPE', 1)
endif

# paths
prefix = get_option('prefix')
cdata.set_quoted('PREFIX', prefix)
cdata.set_quoted('IRCD_PREFIX', prefix)

libexec_dir = prefix / 'bin'
cdata.set_quoted('PKGLIBEXECDIR', libexec_dir)

etc_dir = prefix / 'etc'
cdata.set_quoted('ETC_DIR', etc_dir)
cdata.set_quoted('PKGRUNDIR', etc_dir)
cdata.set_quoted('PKGLOCALSTATEDIR', etc_dir)

log_dir = prefix / 'logs'
cdata.set_quoted('LOG_DIR', log_dir)

help_dir = prefix / 'help'
cdata.set_quoted('HELP_DIR', help_dir)

module_dir = prefix / 'modules'
cdata.set_quoted('MODULE_DIR', module_dir)

cdata.set_quoted('PROGRAM_PREFIX', '')

# Build a combined install-time RPATH so installed binaries find both the
# project's own shared libraries (libircd.so, libop.so) and any external
# dependencies (e.g. wolfssl) that live outside the standard lib search path.
# Placed here — after all deps are found — so wolfssl_dep.get_variable() works.
_ircd_rpath = get_option('prefix') / get_option('libdir')
# Try pkg-config first; fall back to probing common source-install prefixes.
_wssl_libdir = wolfssl_dep.get_variable(pkgconfig: 'libdir', default_value: '')
if _wssl_libdir == ''
  foreach _d : ['/usr/local/lib', '/usr/local/lib64']
    if run_command('test', '-e', _d / 'libwolfssl.so', check: false).returncode() == 0
      _wssl_libdir = _d
      break
    endif
  endforeach
endif
if _wssl_libdir != '' and _wssl_libdir != '/usr/lib' and _wssl_libdir != '/usr/lib64'
  _ircd_rpath = _ircd_rpath + ':' + _wssl_libdir
endif
# Use --disable-new-dtags to emit DT_RPATH instead of DT_RUNPATH.
# DT_RPATH is inherited by transitively-loaded shared libraries (e.g. libircd.so
# loading wolfssl), whereas DT_RUNPATH is only consulted for direct deps of the
# binary itself.
add_project_link_arguments(
  '-Wl,--disable-new-dtags',
  '-Wl,-rpath,' + _ircd_rpath,
  language: 'c')

subdir('include')
subdir('libop')
subdir('ircd')
subdir('modules')
subdir('extensions')
subdir('ssld')
subdir('wsockd')
subdir('discordd')
subdir('tools')
subdir('doc')
subdir('help')
subdir('python')

install_data('.ophion-keep', install_dir: log_dir)

# Ensure the Python modules directory exists after install so operators can
# drop .py files in without having to create it manually.
install_emptydir(module_dir / 'python')

_wolfssl_ver_pc = run_command('pkg-config', '--modversion', 'wolfssl', check: false)
tls_provider = 'wolfssl ' + (_wolfssl_ver_pc.returncode() == 0
  ? _wolfssl_ver_pc.stdout().strip()
  : '(version unknown)')

summary({
  'TLS provider':           tls_provider,
  'io_uring':               liburing_dep.found(),
  'sqlite3':                sqlite3_dep.found(),
  'hyperscan (filter ext)': hyperscan_dep.found(),
  'Python 3 modules':       python_found,
}, section: 'Dependencies', bool_yn: true)
