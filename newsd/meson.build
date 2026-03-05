# ---------------------------------------------------------------------------
# News Bot service daemon — Python (newsd.py)
# ---------------------------------------------------------------------------
#
# newsd connects to Ophion as an IRC bot / network service and delivers
# news headlines from 35+ RSS sources with political-leaning filters.
#
# Build options:
#   -Dnewsd=auto     (default) install if Python is available; skip if not
#   -Dnewsd=enabled  require Python; error if Python dev headers are missing
#   -Dnewsd=disabled skip the news bot entirely
#
# Runtime requirements (not checked at build time):
#   pip3 install feedparser
# ---------------------------------------------------------------------------

_opt_newsd = get_option('newsd')

if _opt_newsd.disabled()
  subdir_done()
endif

if not python_found
  if _opt_newsd.enabled()
    error(
      'News bot (-Dnewsd=enabled) requires Python 3.\n' +
      'Install python3-dev (apt) / python3-devel (dnf) and re-run meson setup\n' +
      'with -Dpython=auto.  To skip the news bot use -Dnewsd=disabled.')
  else
    subdir_done()
  endif
endif

install_data(
  'newsd.py',
  install_dir:  get_option('bindir'),
  rename:       'newsd',
  install_mode: 'rwxr-xr-x',
)

install_data(
  '../doc/newsd.conf.example',
  install_dir: get_option('sysconfdir') / 'ophion',
  rename:      'newsd.conf.example',
)

test(
  'newsd_python',
  _python3,
  args:    [meson.current_source_dir() / 'tests/test_newsd.py'],
  suite:   'newsd',
  timeout: 30,
)

summary({
  'News bot': 'Python (feedparser)',
}, section: 'Dependencies', bool_yn: false)
