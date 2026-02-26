configure_file(input: 'libop_config.h.meson',
  output: 'libop_config.h',
  configuration: cdata)

configure_file(input: 'libop-config.h.meson',
  output: 'libop-config.h',
  configuration: cdata)

libop_serno_h = custom_target(
  'serno.h',
  input: 'serno.h.SH',
  output: 'serno.h',
  command: ['sh', '@INPUT@', '@OUTPUT@'],
  env: {'GIT_DIR': meson.project_source_root() / '.git'}
)

libop_inc = include_directories('.')
