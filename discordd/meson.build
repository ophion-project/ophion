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
#   - Richer events: reply context, attachments, stickers, !identify relay
#
# Runtime requirements (not checked at build time):
#   pip3 install 'websockets>=12.0' 'aiohttp>=3.9'
# ---------------------------------------------------------------------------

if not python_found
  error(
    'discordd requires Python 3 dev headers.\n' +
    'Install python3-dev (apt) / python3-devel (dnf) and pass -Dpython=auto,\n' +
    'or disable the Discord bridge with -Ddiscord-backend=disabled.')
endif

install_data(
  'discordd.py',
  install_dir:  get_option('prefix') / 'bin',
  rename:       'discordd',
  install_mode: 'rwxr-xr-x',
)

# Unit tests — run without a live Discord connection.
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

summary({
  'Discord backend': 'Python (websockets + aiohttp)',
}, section: 'Dependencies', bool_yn: false)
