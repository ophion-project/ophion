_mod_c_args = cc.get_supported_arguments(['-fvisibility=hidden'])
_mod_link   = [libop_lib, ircd_lib]
_mod_incs   = [libop_inc, base_inc]

core_modules = [
  'm_ban',
  'm_die',
  'm_error',
  'm_join',
  'm_kick',
  'm_kill',
  'm_message',
  'm_mode',
  'm_modules',
  'm_nick',
  'm_part',
  'm_quit',
  'm_server',
  'm_squit'
]

foreach core_module : core_modules
  shared_module(core_module,
    core_module + '.c',
    c_args:              _mod_c_args,
    link_with:           _mod_link,
    include_directories: _mod_incs,
    name_prefix: '',
    install: true,
    install_dir: module_dir)
endforeach
