wsockd_exe = executable('wsockd',
  'wsockd.c',
  'sha1.c',
  link_with: [libop_lib],
  install: true,
  install_rpath: _ircd_rpath,
  include_directories: [libop_inc, base_inc])
