libop_version_c = custom_target(
  'version.c',
  input: 'version.c.SH',
  output: 'version.c',
  command: ['sh', '@INPUT@', '@OUTPUT@']
)

if wolfssl_dep.found()
  tls_dep = declare_dependency(dependencies: wolfssl_dep)
elif mbedtls_dep.found()
  tls_dep = declare_dependency(dependencies: mbedtls_dep)
elif gnutls_dep.found()
  tls_dep = declare_dependency(dependencies: gnutls_dep)
else
  tls_dep = declare_dependency()
endif

if liburing_dep.found()
  uring_dep = declare_dependency(dependencies: liburing_dep)
else
  uring_dep = declare_dependency()
endif

libop_lib = shared_library('op',
  'unix.c',
  'win32.c',
  'crypt.c',
  'balloc.c',
  'commio.c',
  'mbedtls.c',
  'openssl.c',
  'gnutls.c',
  'nossl.c',
  'event.c',
  'op_lib.c',
  'op_memory.c',
  'linebuf.c',
  'sendbuf.c',
  'tools.c',
  'helper.c',
  'devpoll.c',
  'epoll.c',
  'io_uring.c',
  'poll.c',
  'ports.c',
  'sigio.c',
  'select.c',
  'kqueue.c',
  'rawbuf.c',
  'patricia.c',
  'dictionary.c',
  'radixtree.c',
  'arc4random.c',
  libop_version_c,
  libop_serno_h,
  dependencies: [librt_dep, tls_dep, uring_dep],
  install: true,
  include_directories: [libop_inc]
)
