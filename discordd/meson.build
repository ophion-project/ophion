# ---------------------------------------------------------------------------
# Discord bridge daemon — C or Python backend
# ---------------------------------------------------------------------------
#
# The Python backend (discordd.py) is the preferred implementation:
#   - asyncio event loop — no blocking sleep() calls
#   - stdlib json module — robust JSON parsing
#   - aiohttp ClientSession — connection-pooled REST with rate limiting
#   - websockets library — correct RFC 6455, handles fragmentation/close
#   - exponential reconnect backoff via asyncio tasks
#
# Runtime requirements for the Python backend:
#   pip3 install 'websockets>=12.0' 'aiohttp>=3.9'
#
# The C backend is the fallback when Python 3 is not available at build time.
# Both backends speak the same newline-delimited IPC wire protocol.
# ---------------------------------------------------------------------------

_discord_opt = get_option('discord-backend')

_use_python = false
if _discord_opt == 'python'
  if not python_found
    error(
      'discord-backend=python requires Python 3. ' +
      'Pass -Dpython=enabled or -Dpython=auto.')
  endif
  _use_python = true
elif _discord_opt == 'auto'
  _use_python = python_found
# else: 'c' — always false
endif

if _use_python
  # Install discordd.py as the discordd executable.
  # The shebang line (#!/usr/bin/env python3) is already present.
  install_data(
    'discordd.py',
    install_dir:  get_option('prefix') / 'bin',
    rename:       'discordd',
    install_mode: 'rwxr-xr-x',
  )

  # Python unit tests — run without a live Discord connection.
  # The test imports discordd.py directly; no binary compilation needed.
  _python3_exe = find_program('python3', required: false)
  if _python3_exe.found()
    test(
      'discord_python',
      _python3_exe,
      args:    [meson.current_source_dir() / 'tests/test_discordd.py'],
      suite:   'discord',
      timeout: 30,
    )
  endif

else  # C backend
  discordd_exe = executable(
    'discordd',
    'discordd.c',
    dependencies:  [wolfssl_dep],
    install:       true,
    install_rpath: _ircd_rpath,
  )

  # C unit tests — codec helpers compiled with DISCORD_NO_MAIN.
  test_discord_codec = executable(
    'test_discord_codec',
    'tests/test_codec.c',
    c_args:              ['-DDISCORD_NO_MAIN'],
    dependencies:        [wolfssl_dep],
    include_directories: [],
  )
  test('discord_codec', test_discord_codec, suite: 'discord')
endif

summary({
  'Discord backend': _use_python ? 'Python (websockets + aiohttp)' : 'C (wolfSSL)',
}, section: 'Dependencies', bool_yn: false)
