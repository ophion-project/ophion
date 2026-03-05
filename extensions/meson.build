extension_dir = module_dir / 'extensions'

_mod_c_args = cc.get_supported_arguments(['-fvisibility=hidden'])
_mod_link   = [libop_lib, ircd_lib]
_mod_incs   = [libop_inc, base_inc]

extensions = [
  'chantype_dummy',
  'chm_adminonly',
  'chm_insecure',
  'chm_nonotice',
  'chm_operonly_compat',
  'chm_operpeace',
  'chm_sslonly_compat',
  'createauthonly',
  'createoperonly',
  'drain',
  'example_module',
  'force_user_invis',
  'helpops',
  'hide_uncommon_channels',
  'hurt',
  'invite_notify',
  'ip_cloaking_unified',
  'm_adminwall',
  'm_echotags',
  'm_extendchans',
  'm_findforwards',
  'm_locops',
  'm_mkpasswd',
  'm_roleplay',
  'm_sendbans',
  'no_kill_services',
  'no_locops',
  'no_oper_invis',
  'override',
  'override_kick_immunity',
  'restrict-unauthenticated',
  'sasl_usercloak',
]

foreach extension : extensions
  shared_module(extension,
    extension + '.c',
    c_args:              _mod_c_args,
    link_with:           _mod_link,
    include_directories: _mod_incs,
    name_prefix: '',
    install: true,
    install_dir: extension_dir)
endforeach

if pcre2_dep.found()
  shared_module('filter',
    'filter.c',
    c_args:              _mod_c_args,
    dependencies:        [pcre2_dep],
    link_with:           _mod_link,
    include_directories: _mod_incs,
    name_prefix: '',
    install: true,
    install_dir: extension_dir)
endif
