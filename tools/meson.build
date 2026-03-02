# ---------------------------------------------------------------------------
# ophion-setup: interactive configuration wizard
# configure_file substitutes @ETC_DIR@ so that the installed script uses
# the correct ircd.conf path for whatever --prefix was given to meson.
# ---------------------------------------------------------------------------
setup_conf = configuration_data()
setup_conf.set('ETC_DIR', etc_dir)
setup_conf.set('LOG_DIR', log_dir)

configure_file(
  input: 'setup.py',
  output: 'ophion-setup',
  configuration: setup_conf,
  install: true,
  install_dir: get_option('bindir'),
  install_mode: 'rwxr-xr-x',
)

executable(meson.project_name() + '-mkpasswd',
  'mkpasswd.c',
  link_with: [libop_lib],
  install: true,
  install_dir: get_option('bindir'),
  install_rpath: _ircd_rpath,
  include_directories: [libop_inc])

executable(meson.project_name() + '-mkfingerprint',
  'mkfingerprint.c',
  link_with: [libop_lib, ircd_lib],
  install: true,
  install_dir: get_option('bindir'),
  install_rpath: _ircd_rpath,
  include_directories: [libop_inc, base_inc])

# Probe wolfSSL for optional DH capabilities used by ophion-mkdhparam.
#
# wc_DhGenerateParams is only present when wolfSSL is built with
# --enable-dhkeysize (which sets WOLFSSL_DH_GENERATE_PARAMS internally).
# Detect it via a link test so that -generate works whenever the library
# supports it, even if the consumer's options.h was generated without the flag.
_wssl_dh_generate = cc.has_function('wc_DhGenerateParams',
  prefix: '#include <wolfssl/wolfcrypt/dh.h>',
  dependencies: wolfssl_dep)

# wc_DhSetNamedKey is the entry-point for the pre-computed FFDHE groups
# (RFC 7919 / 3072-bit and 4096-bit).  Present when wolfSSL is built with
# --enable-ffdhe (sets WOLFSSL_FFDHE_* / HAVE_FFDHE).
_wssl_ffdhe = cc.has_function('wc_DhSetNamedKey',
  prefix: '#include <wolfssl/wolfcrypt/dh.h>',
  dependencies: wolfssl_dep)

_mkdhparam_args = []
if _wssl_dh_generate
  _mkdhparam_args += ['-DWOLFSSL_DH_GENERATE_PARAMS']
endif
if _wssl_ffdhe
  _mkdhparam_args += ['-DHAVE_FFDHE']
endif

executable(meson.project_name() + '-mkdhparam',
  'mkdhparam.c',
  c_args: _mkdhparam_args,
  dependencies: [wolfssl_dep],
  install: true,
  install_dir: get_option('bindir'),
  install_rpath: _ircd_rpath)

summary({
  'FFDHE groups (3072 / 4096)': _wssl_ffdhe,
  'DH prime generation (-generate)': _wssl_dh_generate,
}, section: 'ophion-mkdhparam', bool_yn: true)
