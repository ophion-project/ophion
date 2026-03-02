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
# wolfSSL's --enable-opensslall adds -DHAVE_FFDHE_3072 and -DWOLFSSL_DH_EXTRA
# to AM_CFLAGS when building the library, but these are NOT written to
# options.h (only OPENSSL_ALL is written there via AC_DEFINE).  Any probe
# that reads options.h for these defines will therefore always return NO on
# an opensslall build, even though the symbols are fully compiled in.
#
# Use plain link tests: the symbol is present iff the feature is compiled in.
# False positives (stubs returning NOT_COMPILED_IN) only arise on minimal
# builds that lack OPENSSL_EXTRA — which is already caught by the hard check
# above, so any wolfSSL that reaches these probes is correctly built.
#
# wolfSSL ≥ 5.8.0: settings.h no longer unconditionally includes options.h.
# It only does so when EXTERNAL_OPTS_OPENVPN or WOLFSSL_USE_OPTIONS_H is
# defined (the latter is typically injected by wolfssl's own CFLAGS from
# pkg-config when the library is built, but not by downstream probes).
# wc_DhGenerateParams is declared inside #ifdef WOLFSSL_KEY_GEN in dh.h, so
# without options.h being included first, WOLFSSL_KEY_GEN is never defined and
# the function is never declared, causing a compile-time failure in the probe.
# Fix: include <wolfssl/options.h> explicitly before <wolfssl/wolfcrypt/dh.h>.

_wssl_dh_generate = cc.links('''
  #include <wolfssl/options.h>
  #include <wolfssl/wolfcrypt/dh.h>
  int main(void) {
    void *p = (void *)&wc_DhGenerateParams;
    return !p;
  }
''', dependencies: wolfssl_dep, name: 'wolfSSL DH prime generation')

_wssl_ffdhe = cc.links('''
  #include <wolfssl/options.h>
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
  'FFDHE named groups (3072 / 4096)': _wssl_ffdhe,
  'DH prime generation (-generate, max 3072-bit)': _wssl_dh_generate,
}, section: 'ophion-mkdhparam', bool_yn: true)
