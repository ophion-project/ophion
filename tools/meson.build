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
# cc.has_function() is unreliable here: wc_DhGenerateParams always links
# (wolfSSL compiles it unconditionally, returning NOT_COMPILED_IN when the
# feature is disabled), so a bare link test cannot distinguish a real
# implementation from a stub.  Instead use cc.links() which combines:
#   1. A compile-time check that wolfSSL's options.h advertises the capability.
#   2. A link-time check that the symbol is actually exported.
#
# wolfSSL option flags actually written to options.h by the relevant
# configure flags:
#   --enable-dhkeysize  →  WOLFSSL_DH_EXTRA  (+ WOLFSSL_DH_GENERATE_PARAMS
#                                               on older releases)
#   --enable-ffdhe      →  HAVE_FFDHE_3072, HAVE_FFDHE_2048, …
#                          (NOT the WOLFSSL_FFDHE_* or HAVE_FFDHE names)

# DH prime generation: require at least one of the known wolfSSL enable flags
# in options.h AND confirm wc_DhGenerateParams links.
_wssl_dh_generate = cc.links('''
  #include <wolfssl/options.h>
  #if !defined(WOLFSSL_DH_GENERATE_PARAMS) && !defined(WOLFSSL_DH_EXTRA)
  #error "wc_DhGenerateParams not available in this wolfSSL build"
  #endif
  #include <wolfssl/wolfcrypt/dh.h>
  int main(void) {
    void *p = (void *)&wc_DhGenerateParams;
    return !p;
  }
''', dependencies: wolfssl_dep, name: 'wolfSSL DH prime generation')

# FFDHE pre-computed groups: require HAVE_FFDHE_3072 (the per-size flag that
# wolfSSL actually writes to options.h) or the older WOLFSSL_FFDHE_3072 /
# HAVE_FFDHE names, AND confirm wc_DhSetNamedKey links.
_wssl_ffdhe = cc.links('''
  #include <wolfssl/options.h>
  #if !defined(HAVE_FFDHE_3072) && !defined(WOLFSSL_FFDHE_3072) && !defined(HAVE_FFDHE)
  #error "FFDHE not available in this wolfSSL build"
  #endif
  #include <wolfssl/wolfcrypt/dh.h>
  int main(void) {
    void *p = (void *)&wc_DhSetNamedKey;
    return !p;
  }
''', dependencies: wolfssl_dep, name: 'wolfSSL FFDHE')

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
