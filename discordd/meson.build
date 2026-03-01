# ---------------------------------------------------------------------------
# Discord bridge daemon
# ---------------------------------------------------------------------------
#
# Primary implementation: discordd.py (Python, default)
#   - asyncio event loop — no blocking sleep() calls
#   - stdlib json.loads — replaces fragile hand-rolled field scanner
#   - aiohttp ClientSession — connection-pooled REST, X-RateLimit tracking
#   - websockets asyncio API — correct RFC 6455: fragmentation, pong, close
#   - asyncio.create_task() heartbeat — fully decoupled from data reads
#   - Exponential reconnect backoff (1 s → 60 s)
#   - Richer events: reply context, attachments, stickers, !identify relay
#
# Runtime requirements:
#   pip3 install 'websockets>=12.0' 'aiohttp>=3.9'
#
# Legacy C backend (pass -Ddiscord-backend=c):
#   - No extra runtime dependencies; uses wolfSSL for TLS
#   - All wire protocol commands and events are identical
# ---------------------------------------------------------------------------

_discord_opt = get_option('discord-backend')

_use_python = false
if _discord_opt == 'python'
  if not python_found
    error(
      'discord-backend=python requires Python 3 dev headers.\n' +
      'Either install python3-dev (apt) / python3-devel (dnf) and ensure\n' +
      '-Dpython=auto, or fall back to the C daemon with -Ddiscord-backend=c.')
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
