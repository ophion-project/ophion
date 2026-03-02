configure_file(input: 'setup.h.meson',
  output: 'setup.h',
  configuration: cdata)

serno_h = custom_target(
  'serno.h',
  input: 'serno.h.SH',
  output: 'serno.h',
  command: ['sh', '@INPUT@', '@OUTPUT@'],
  env: {'GIT_DIR': meson.project_source_root() / '.git'}
)

base_inc = include_directories('.')
