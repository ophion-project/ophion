ircd_version_c = custom_target(
  'version.c',
  input: 'version.c.SH',
  output: 'version.c',
  command: ['sh', '@INPUT@', '@OUTPUT@']
)

# Conditionally include zstd link-compression source and dependency.
ircd_zstd_src  = libzstd_dep.found() ? ['zstd_link.c'] : []
ircd_zstd_deps = libzstd_dep.found() ? [libzstd_dep]   : []

# Conditionally include Python bridge source and dependency.
ircd_python_src  = python_found ? ['pymod.c'] : []
ircd_python_deps = python_dep

# msgpack framing is always compiled (no external dependency).
ircd_msgpack_src = ['msgpack_link.c']

ircd_lib = shared_library('ircd',
  'services_db.c',
  'services_core.c',
  'services_sync.c',
  'account.c',
  'auth_oper.c',
  'authproc.c',
  'discordproc.c',
  'bans_db.c',
  'cache.c',
  'capability.c',
  'channel.c',
  'channel_access.c',
  'chm_builtin.c',
  'chmode.c',
  'class.c',
  'client.c',
  'conf_parser.c',
  'dns.c',
  'res.c',
  'extban.c',
  'flood.c',
  'getopt.c',
  'hash.c',
  'hook.c',
  'hostmask.c',
  'ircd.c',
  'ircd_signal.c',
  'listener.c',
  'logger.c',
  'match.c',
  'modules.c',
  'monitor.c',
  'msgbuf.c',
  'newconf.c',
  'operhash.c',
  'packet.c',
  'parse.c',
  'privilege.c',
  'propertyset.c',
  'ratelimit.c',
  'reject.c',
  'restart.c',
  's_conf.c',
  's_newconf.c',
  's_serv.c',
  's_user.c',
  'um_builtin.c',
  'scache.c',
  'send.c',
  'snomask.c',
  'sslproc.c',
  'substitution.c',
  'supported.c',
  'tgchange.c',
  'whowas.c',
  'wsproc.c',
  ircd_zstd_src,
  ircd_msgpack_src,
  ircd_python_src,
  serno_h,
  ircd_version_c,
  dependencies: [wolfssl_dep, libdl_dep, sqlite3_dep] + ircd_zstd_deps + ircd_python_deps,
  include_directories: [libop_inc, base_inc],
  install: true,
  link_with: [libop_lib])

subdir('ophion')
