# ---------------------------------------------------------------------------
# Discord bridge daemon — Python (discordd.py)
# ---------------------------------------------------------------------------
#
# discordd.py bridges the Ophion IRC daemon with the Discord Gateway.
# It is spawned by ircd via op_helper_start() and communicates via the
# two pipe fds in IFD / OFD (same convention as authd / ssld).
#
# Features:
#   - asyncio event loop — no blocking sleep() calls
#   - stdlib json.loads — robust JSON handling
#   - aiohttp ClientSession — connection-pooled REST, X-RateLimit tracking
#   - websockets asyncio API — correct RFC 6455: fragmentation, pong, close
#   - asyncio.create_task() heartbeat — fully decoupled from data reads
#   - Exponential reconnect backoff (1 s → 60 s)
#   - Discord markdown → IRC formatting (bold, italic, underline, code, etc.)
#   - @mention resolution to IRC nicks via per-session user map
#   - Embed previews (title, description, url)
#   - Multi-line message splitting (up to 10 lines per message)
#   - Richer events: reply context, attachments, stickers, !identify relay
#
# Build options:
#   -Ddiscord=auto     (default) install if Python is available; skip silently if not
#   -Ddiscord=enabled  require Python; error if Python dev headers are missing
#   -Ddiscord=disabled skip the Discord bridge entirely
#
# Runtime requirements (not checked at build time):
#   pip3 install 'websockets>=12.0' 'aiohttp>=3.9'
# ---------------------------------------------------------------------------

_opt_discord = get_option('discord')

# discord=disabled: skip everything.
if _opt_discord.disabled()
  subdir_done()
endif

# discord=auto or enabled: require Python 3 dev headers.
if not python_found
  if _opt_discord.enabled()
    error(
      'Discord bridge (-Ddiscord=enabled) requires Python 3 dev headers.\n' +
      'Install python3-dev (apt) / python3-devel (dnf) and re-run meson setup\n' +
      'with -Dpython=auto (or -Dpython=enabled).\n' +
      'To skip the Discord bridge entirely, use -Ddiscord=disabled.')
  else
    # auto mode: Python unavailable — silently skip the Discord bridge.
    subdir_done()
  endif
endif

install_data(
  'discordd.py',
  install_dir:  get_option('bindir'),
  rename:       'discordd',
  install_mode: 'rwxr-xr-x',
)

# Unit tests — run without a live Discord connection.
# _python3 comes from the root meson.build; subdir_done() above ensures we
# only reach this point when python_found is true.
test(
  'discord_python',
  _python3,
  args:    [meson.current_source_dir() / 'tests/test_discordd.py'],
  suite:   'discord',
  timeout: 30,
)

summary({
  'Discord bridge': 'Python (websockets + aiohttp)',
}, section: 'Dependencies', bool_yn: false)
