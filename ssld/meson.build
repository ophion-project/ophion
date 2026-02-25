ssld_exe = executable('ssld',
  'ssld.c',
  link_with: [libop_lib],
  install: true,
  install_rpath: get_option('prefix') / get_option('libdir'),
  include_directories: [libop_inc, base_inc])
