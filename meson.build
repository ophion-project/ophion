project('ophion', 'c',
  version : '0.10',
  license : 'GPL-2.0-or-later',
  meson_version : '>=0.60',
  default_options : [
    'c_std=gnu11',
    'warning_level=2',
    'b_pie=true',
    'b_lto=true',              # link-time optimisation; use -Db_lto=false for faster debug builds
  ])

cc = meson.get_compiler('c')

# ---------------------------------------------------------------------------
# Compiler hardening and diagnostic flags
# ---------------------------------------------------------------------------
# cc.get_supported_arguments() silently drops flags the compiler does not
# recognise, so this works on both GCC and Clang without ifdefs.
_warn_flags = cc.get_supported_arguments(
  '-Wmissing-prototypes',
  '-Wstrict-prototypes',
  '-Wformat-security',
  '-Wold-style-definition',
  '-Wno-unused-parameter',      # nossl.c / stub files are intentionally empty
  '-Wvla',                      # variable-length arrays can silently overflow the stack
  '-Wimplicit-fallthrough',     # catch missing break in switch without explicit annotation
  '-Wnull-dereference',         # catch obvious null-pointer dereference patterns (GCC)
  '-Wduplicated-cond',          # catch identical conditions in if/else chains (GCC)
  '-Wshadow',                   # catch local variables silently shadowing outer-scope names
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

# _FORTIFY_SOURCE requires -O1 or higher; meson's 'plain' and 'debug'
# buildtypes use -O0, so restrict it to optimised builds.
# Prefer level 3 (GCC 12+ / glibc 2.34+) which adds bounds-checked read/printf
# variants; fall back to level 2 on older toolchains.
# -Wp,-U_FORTIFY_SOURCE clears any system-set value to avoid redefinition warnings.
if get_option('optimization') not in ['0', 'plain']
  _fs3 = cc.get_supported_arguments('-Wp,-U_FORTIFY_SOURCE,-D_FORTIFY_SOURCE=3')
  if _fs3.length() > 0
    add_project_arguments(_fs3, language: 'c')
  else
    add_project_arguments('-D_FORTIFY_SOURCE=2', language: 'c')
  endif
endif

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

# TLS: wolfSSL is the sole TLS provider, used via its native API.
# --enable-opensslextra is NOT required; only the plain wolfSSL build is needed.
# Certificate fingerprinting uses wolfCrypt (wc_ShaHash/wc_Sha256Hash/wc_Sha512Hash,
# wc_GetPubKeyDerFromCert) and wolfSSL_X509_get_der, all available in a plain build.
wolfssl_dep = dependency('wolfssl', required: true)

cdata.set('HAVE_WOLFSSL', true)

# Link-time sanity check: wolfSSL_accept must be present.
_wolfssl_check_prefix = '#include <wolfssl/ssl.h>'

if not cc.has_function('wolfSSL_accept',
    prefix: _wolfssl_check_prefix,
    dependencies: wolfssl_dep)
  error('wolfssl library is missing \'wolfSSL_accept\'.\n' +
        'Ensure wolfssl is correctly installed.')
endif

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
_rpath_link_args = cc.get_supported_link_arguments(
  '-Wl,--disable-new-dtags',
  '-Wl,-rpath,' + _ircd_rpath,
)
add_project_link_arguments(_rpath_link_args, language: 'c')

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

_discord_opt = get_option('discord')
_discord_built = python_found and not _discord_opt.disabled()

summary({
  'TLS provider':           tls_provider,
  'io_uring':               liburing_dep.found(),
  'sqlite3':                sqlite3_dep.found(),
  'hyperscan (filter ext)': hyperscan_dep.found(),
  'zstd compression':       libzstd_dep.found(),
  'Python 3 modules':       python_found,
  'Discord bridge':         _discord_built,
}, section: 'Dependencies', bool_yn: true)

summary({
  'Build type':        get_option('buildtype'),
  'Optimization':      get_option('optimization'),
  'PIE':               get_option('b_pie'),
  'LTO':               get_option('b_lto'),
  'FORTIFY':           get_option('optimization') not in ['0', 'plain'],
  'RELRO + BIND_NOW':  _sec_link_args.contains('-Wl,-z,relro'),
  'Stack clash prot':  _harden_flags.contains('-fstack-clash-protection'),
  'Intel CET (x86)':   _harden_flags.contains('-fcf-protection=full'),
}, section: 'Build', bool_yn: true)
