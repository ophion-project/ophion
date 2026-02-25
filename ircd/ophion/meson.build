ircd_exe = executable(meson.project_name(),
  'main.c',
  include_directories: [libop_inc, base_inc],
  install: true,
  install_rpath: get_option('prefix') / get_option('libdir'),
  link_with: [libop_lib, ircd_lib])
