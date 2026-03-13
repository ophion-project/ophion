project('ophion', 'c',
  version : '0.14',
  license : 'GPL-2.0-or-later',
  meson_version : '>=0.60',
  default_options : [
    'buildtype=debugoptimized', # debug symbols + -O2; use --buildtype=release for production
    'c_std=gnu11,c11',  # gnu11 for GCC/Clang; c11 fallback for MSVC
    'warning_level=2',
    'b_pie=true',
    'b_lto=true',
  ])

cc = meson.get_compiler('c')
fs = import('fs')

# ---------------------------------------------------------------------------
# Compiler hardening and diagnostic flags
# ---------------------------------------------------------------------------
# cc.get_supported_arguments() silently drops flags the compiler does not
# recognise, so this works on both GCC and Clang without ifdefs.
_warn_flags = cc.get_supported_arguments(
  '-Wmissing-prototypes',
  '-Wstrict-prototypes',
  '-Wformat-security',          # warn on unsafe printf-family usage
  '-Wformat-truncation',        # warn when snprintf output is known to be truncated
  '-Wold-style-definition',
  '-Wno-unused-parameter',      # nossl.c / stub files are intentionally empty
  '-Wvla',                      # variable-length arrays can silently overflow the stack
  '-Wimplicit-fallthrough',     # catch missing break in switch without explicit annotation
  '-Wnull-dereference',         # catch obvious null-pointer dereference patterns (GCC)
  '-Wduplicated-cond',          # catch identical conditions in if/else chains (GCC)
  '-Wshadow',                   # catch local variables silently shadowing outer-scope names
  # Implicit function declarations are not allowed in C99+ and mask missing headers;
  # int<->pointer conversions without a cast are always bugs.
  '-Werror=implicit-function-declaration',
  '-Werror=int-conversion',
)
add_project_arguments(_warn_flags, language: 'c')


_harden_flags = cc.get_supported_arguments(
  # Stack / memory safety
  '-fstack-protector-strong',    # guard return addresses against stack-buffer overflows
  '-fstack-clash-protection',    # probe large stack allocations; prevents stack-clash attacks
  '-fno-strict-aliasing',        # IRC server code uses type-punning idioms
  # Code-generation hardening
  '-fno-plt',                    # inline GOT calls; removes PLT as a ROP gadget source
  '-ffunction-sections',         # one ELF section per function — enables linker dead-code GC
  '-fdata-sections',             # one ELF section per variable — enables linker dead-data GC
  '-fcf-protection=full',        # Intel CET: shadow-stack + indirect-branch tracking (x86 only)
)
add_project_arguments(_harden_flags, language: 'c')

# ---------------------------------------------------------------------------
# Pure optimisation flags (no security motivation)
# ---------------------------------------------------------------------------
# Filtered via cc.get_supported_arguments() so unknown flags are silently
# dropped on Clang or older GCC versions.
_opt_flags = cc.get_supported_arguments(
  # Within-DSO calls bypass the PLT even without -fno-plt; allows the
  # compiler to inline and devirtualise across translation units inside
  # libircd.so.  Safe because ircd symbols are never subject to LD_PRELOAD
  # interposition in normal operation.
  '-fno-semantic-interposition',
  # Merge identical string / floating-point constants across translation
  # units, reducing binary size and improving i-cache utilisation.
  '-fmerge-all-constants',
)
add_project_arguments(_opt_flags, language: 'c')

# _FORTIFY_SOURCE requires -O1 or higher; meson's 'plain' and 'debug' (not
# 'debugoptimized') buildtypes use -O0, so restrict it to optimised builds.
# Prefer level 3 (GCC 12+ / glibc 2.34+) which adds bounds-checked read/printf
# variants; fall back to level 2 on older toolchains.
# -Wp,-U_FORTIFY_SOURCE clears any system-set value to avoid redefinition warnings.
if get_option('optimization') not in ['0', 'plain']
  _fs3 = cc.get_supported_arguments('-Wp,-U_FORTIFY_SOURCE,-D_FORTIFY_SOURCE=3')
  add_project_arguments(_fs3.length() > 0 ? _fs3 : ['-D_FORTIFY_SOURCE=2'], language: 'c')
endif

# configuration_data must be declared before any cdata.set() calls below.
cdata = configuration_data()

# libdl (Unix only; Windows uses LoadLibrary)
libdl_dep = cc.find_library('dl', has_headers: ['dlfcn.h'], required: false)

# Windows socket libraries (Winsock2 + Mswsock for WSARecv/WSASend IOCP ops)
win32_socket_dep = []
if host_machine.system() == 'windows'
  win32_socket_dep = [
    cc.find_library('ws2_32',  required: true),
    cc.find_library('mswsock', required: true),
  ]
endif

# liburing (io_uring backend)
# Try pkg-config/cmake first; fall back to manual header+library detection
# (some distros like Arch ship liburing without a pkg-config file).
# Pass -Dio-uring=disabled to skip even when liburing is installed.
_opt_uring = get_option('io-uring')
liburing_dep = dependency('liburing', required: _opt_uring)
if not liburing_dep.found() and _opt_uring.allowed()
  liburing_dep = cc.find_library('uring', has_headers: ['liburing.h'], required: false)
endif
if liburing_dep.found()
  cdata.set('HAVE_LIBURING', 1)
endif

# librt
librt_dep = cc.find_library('rt', has_headers: ['signal.h', 'time.h'], required: false)

# flex / bison — the conf parser is hand-written (conf_parser.c) and no
# .l/.y grammar files exist in the tree.  These generators are kept for
# future use but must not block the build on platforms where flex/bison
# are unavailable (e.g. Windows MSVC toolchain without MSYS2/Cygwin).
flex = find_program('flex', required: false)
bison = find_program('bison', required: false)

if flex.found()
  flex_gen = generator(flex,
    output: '@PLAINNAME@.y.c',
    arguments: ['-o', '@OUTPUT@', '@INPUT@'])
endif

if bison.found()
  bison_gen = generator(bison,
    output: ['@BASENAME@.c', '@BASENAME@.h'],
    arguments: ['@INPUT@', '--defines=@OUTPUT1@', '--output=@OUTPUT0@'])
endif

# TLS: wolfSSL is the sole TLS provider, used via its native API.
#
# wolfssl.c uses several functions that are gated by OPENSSL_EXTRA in the
# wolfSSL headers (wolfSSL_X509_free, wolfSSL_X509_load_certificate_file, and
# wolfSSL_CTX_set1_curves_list).  wolfSSL must therefore be built with:
#   --enable-opensslall   (sets OPENSSL_ALL → OPENSSL_EXTRA in settings.h)
# or at minimum:
#   --enable-opensslextra (sets OPENSSL_EXTRA directly)
#
# Note: since wolfSSL 5.8.0, --enable-opensslall and --enable-opensslcoexist
# are mutually exclusive.  Distro packages that switched to coexist-only mode
# (e.g. Arch wolfssl ≥ 5.8.4) do NOT provide OPENSSL_EXTRA and will not work.
# In that case, rebuild wolfSSL from source:
#   ./configure --enable-opensslall --enable-keygen --prefix=/usr
wolfssl_dep = dependency('wolfssl', required: true)

cdata.set('HAVE_WOLFSSL', 1)

# Verify that wolfSSL was built with OPENSSL_EXTRA (or OPENSSL_ALL which implies
# it via settings.h).  wolfSSL_X509_free is only declared in ssl.h when one of
# {OPENSSL_EXTRA, OPENSSL_EXTRA_X509_SMALL, KEEP_PEER_CERT, KEEP_OUR_CERT,
# SESSION_CERTS} is defined, and is used unconditionally in wolfssl.c.
# Use cc.links() so that settings.h gets to map OPENSSL_ALL → OPENSSL_EXTRA
# before ssl.h evaluates its guards.
if not cc.links('''
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/settings.h>
    #ifndef OPENSSL_EXTRA
    #error "wolfSSL built without OPENSSL_EXTRA"
    #endif
    #include <wolfssl/ssl.h>
    int main(void) { void *p = (void *)&wolfSSL_X509_free; return !p; }
  ''', dependencies: wolfssl_dep, name: 'wolfSSL OPENSSL_EXTRA / X509 support')
  error('''wolfSSL is missing OPENSSL_EXTRA support.

wolfssl.c requires wolfSSL_X509_free and related X509 functions that are only
compiled when wolfSSL is built with --enable-opensslall or --enable-opensslextra.

Since wolfSSL 5.8.0, --enable-opensslall and --enable-opensslcoexist are
mutually exclusive.  Distro packages that use coexist-only mode do not work.

Rebuild wolfSSL from source:
  ./configure --enable-opensslall --enable-keygen --prefix=/usr
  make && sudo make install''')
endif

# sqlite3 — required by ircd (services_db.c and bans_db.c).
# Try pkg-config first; fall back to direct library+header probe for distros
# (e.g. Alpine, some Gentoo configs) that don't ship a sqlite3.pc file.
sqlite3_dep = dependency('sqlite3', required: false)
if not sqlite3_dep.found()
  sqlite3_dep = cc.find_library('sqlite3', has_headers: ['sqlite3.h'], required: false)
endif
if not sqlite3_dep.found()
  error('sqlite3 not found. Install libsqlite3-dev (apt) / sqlite-devel (dnf) / sqlite (pacman) / sqlite-dev (apk).')
endif

# pcre2 — optional; enables the regex-based spam filter extension.
# PCRE2 replaces the old Hyperscan dependency: patterns are PCRE2 regex strings
# compiled on the server with JIT, eliminating the external compile-and-upload
# workflow that Hyperscan required.
# Pass -Dfilter=disabled to skip even when pcre2 is installed.
_opt_filter = get_option('filter')
pcre2_dep = dependency('libpcre2-8', required: _opt_filter)
if not pcre2_dep.found() and _opt_filter.allowed()
  pcre2_dep = cc.find_library('pcre2-8', has_headers: ['pcre2.h'], required: false)
endif
_pcre2_jit = false
if pcre2_dep.found()
  cdata.set('HAVE_PCRE2', 1)
  # Probe for JIT support at configure time by querying PCRE2_CONFIG_JIT.
  # JIT is available on x86/x86-64/ARM and silently skipped on others.
  _pcre2_jit = cc.links('''
    #define PCRE2_CODE_UNIT_WIDTH 8
    #include <pcre2.h>
    int main(void) {
      uint32_t n = 0;
      return pcre2_config(PCRE2_CONFIG_JIT, &n) == 0 && n ? 0 : 1;
    }
  ''', dependencies: pcre2_dep, name: 'PCRE2 JIT support')
  if _pcre2_jit
    cdata.set('HAVE_PCRE2_JIT', 1)
  endif
endif

# zstd — optional; enables CAP_ZSTD server-link compression.
# Try pkg-config; fall back to direct library probe (header is 'zstd.h').
libzstd_dep = dependency('libzstd', required: false)
if not libzstd_dep.found()
  libzstd_dep = cc.find_library('zstd', has_headers: ['zstd.h'], required: false)
endif
if libzstd_dep.found()
  cdata.set('HAVE_LIBZSTD', 1)
endif

# libmaxminddb — optional; enables GeoIP country/city/ASN lookups for connecting users.
# GeoIP is a core feature; when this library is present the server automatically
# probes well-known paths for MaxMind .mmdb database files and enriches every
# connecting user with country, region, city, and ASN data.
# Pass -Dgeoip=disabled to skip even when the library is installed.
_opt_geoip = get_option('geoip')
mmdb_dep = dependency('libmaxminddb', required: _opt_geoip)
if not mmdb_dep.found() and _opt_geoip.allowed()
  mmdb_dep = cc.find_library('maxminddb', has_headers: ['maxminddb.h'], required: false)
endif
if mmdb_dep.found()
  cdata.set('HAVE_MAXMINDDB', 1)
endif

# Python 3 — optional; enables Python module support (pymod.c).
# Pass -Dpython=disabled to skip even when Python 3 dev headers are present.
python_found = false
python_dep = []
if get_option('python').allowed()
  _python3 = import('python').find_installation('python3', required: false)
  if _python3.found()
    _python_dep = _python3.dependency(embed: true, required: false)
    if _python_dep.found()
      python_dep = [_python_dep]
      python_found = true
      cdata.set('HAVE_PYTHON3', 1)
    endif
  endif
endif

# branding
cdata.set_quoted('BRANDING_NAME', meson.project_name())
cdata.set_quoted('BRANDING_VERSION', meson.project_version())

# nicklen / topiclen / whowas size
cdata.set('NICKLEN',                get_option('nicklen'))
cdata.set('TOPICLEN',               get_option('topiclen'))
cdata.set('NICKNAMEHISTORYLENGTH',  get_option('whowas-history-length'))

# heap sizes — [size_bytes, [define, ...]]
foreach heap : [
  [256,   ['PCLIENT_HEAP_SIZE', 'ND_HEAP_SIZE', 'CONFITEM_HEAP_SIZE', 'AWAY_HEAP_SIZE']],
  [1024,  ['LCLIENT_HEAP_SIZE', 'MONITOR_HEAP_SIZE', 'FD_HEAP_SIZE']],
  [4096,  ['BAN_HEAP_SIZE', 'TOPIC_HEAP_SIZE', 'LINEBUF_HEAP_SIZE']],
  [8192,  ['CHANNEL_HEAP_SIZE', 'CLIENT_HEAP_SIZE', 'USER_HEAP_SIZE', 'DNODE_HEAP_SIZE']],
  [32768, ['MEMBER_HEAP_SIZE']],
]
  foreach name : heap[1]
    cdata.set(name, heap[0])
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
  if cc.has_function(f[1], prefix: '#include <' + f[2] + '>') and cc.has_header_symbol(f[2], f[1])
    cdata.set(f[0], 1)
  endif
endforeach

# GNU-extension functions that require _GNU_SOURCE to be visible in headers.
# Checked separately with an explicit prefix so they're found on Linux.
gnu_ext_functions = [
  ['HAVE_ACCEPT4', 'accept4', 'sys/socket.h'],
  ['HAVE_PIPE2',   'pipe2',   'unistd.h'],
]
foreach f : gnu_ext_functions
  if cc.has_function(f[1],
       prefix: '#define _GNU_SOURCE 1\n#include <' + f[2] + '>')
    cdata.set(f[0], 1)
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

cdata.set_quoted('PKGLIBEXECDIR', prefix / get_option('bindir'))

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
# RPATH is a POSIX/ELF concept; skip the entire section on Windows where
# DLL search order is controlled by PATH and the application directory.
# Placed here — after all deps are found — so wolfssl_dep.get_variable() works.
_ircd_rpath = prefix / get_option('libdir')
if host_machine.system() != 'windows'
  # Try pkg-config first; fall back to probing common source-install prefixes.
  _wssl_libdir = wolfssl_dep.get_variable(pkgconfig: 'libdir', default_value: '')
  if _wssl_libdir == ''
    foreach _d : ['/usr/local/lib', '/usr/local/lib64']
      if fs.is_file(_d / 'libwolfssl.so')
        _wssl_libdir = _d
        break
      endif
    endforeach
  endif
  if _wssl_libdir != '' and _wssl_libdir != _ircd_rpath and _wssl_libdir not in ['/usr/lib', '/usr/lib64', '/lib', '/lib64']
    _ircd_rpath = _ircd_rpath + ':' + _wssl_libdir
  endif
endif
# Security hardening linker flags.
# -z,relro      : make GOT, .ctors, .dtors read-only after relocation (partial RELRO)
# -z,now        : eager symbol binding; combined with relro gives full RELRO
# -z,noexecstack: mark PT_GNU_STACK non-executable — defence against shellcode
# --gc-sections : discard unreachable functions/data (requires -ffunction/data-sections)
# All flags are filtered via get_supported_link_arguments() so the build
# stays clean on macOS / LLVM lld which lack some GNU ld extensions.
_sec_link_args = cc.get_supported_link_arguments(
  '-Wl,-z,relro',
  '-Wl,-z,now',
  '-Wl,-z,noexecstack',
  '-Wl,--gc-sections',
)
add_project_link_arguments(_sec_link_args, language: 'c')

# Emit DT_RPATH instead of DT_RUNPATH so that transitively-loaded shared
# libraries (e.g. libircd.so loading wolfssl) also benefit from the path.
# --disable-new-dtags is GNU ld-specific; use get_supported_link_arguments()
# so the build stays clean on macOS/LLVM ld.
add_project_link_arguments(
  cc.get_supported_link_arguments(
    '-Wl,--disable-new-dtags',
    '-Wl,-rpath,' + _ircd_rpath,
  ),
  language: 'c')

subdir('include')
subdir('libop')
subdir('ircd')
subdir('modules')
subdir('extensions')
subdir('ssld')
subdir('wsockd')
subdir('discordd')
subdir('fuzz')
subdir('tools')
subdir('doc')
subdir('help')
subdir('python')
subdir('python_modules')

install_data('.ophion-keep', install_dir: log_dir)

# Ensure the Python modules directory exists after install so operators can
# drop .py files in without having to create it manually.
install_emptydir(module_dir / 'python')

_wssl_ver = wolfssl_dep.version()
tls_provider = 'wolfssl ' + (_wssl_ver != 'unknown' ? _wssl_ver : '(version unknown)')

summary({
  'TLS provider':           tls_provider,
  'io_uring':               liburing_dep.found(),
  'sqlite3':                sqlite3_dep.found(),
  'pcre2 (filter ext)':     pcre2_dep.found(),
  'pcre2 JIT':              _pcre2_jit,
  'zstd compression':       libzstd_dep.found(),
  'GeoIP (libmaxminddb)':   mmdb_dep.found(),
  'Python 3 modules':       python_found,
}, section: 'Dependencies', bool_yn: true)

summary({
  'Platform':          host_machine.system() + ' / ' + host_machine.cpu_family(),
  'Compiler':          cc.get_id() + ' ' + cc.version(),
  'Build type':        get_option('buildtype'),
  'Optimization':      get_option('optimization'),
  'Debug symbols':     get_option('debug'),
  'PIE':               get_option('b_pie'),
  'LTO':               get_option('b_lto'),
  'FORTIFY':           get_option('optimization') not in ['0', 'plain'],
  'RELRO + BIND_NOW':  _sec_link_args.contains('-Wl,-z,relro'),
  'Stack clash prot':  _harden_flags.contains('-fstack-clash-protection'),
  'Intel CET (x86)':   _harden_flags.contains('-fcf-protection=full'),
}, section: 'Build', bool_yn: true)
