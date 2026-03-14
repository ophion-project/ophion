#!/usr/bin/env python3
"""discordd — Discord Gateway bridge for Ophion ircd.

Spawned by ircd via op_helper_start().  Communication uses two pipe fds
passed in the IFD / OFD environment variables as newline-terminated text
lines (same convention as authd / ssld).

Requirements:
    pip3 install 'websockets>=12.0' 'aiohttp>=3.9'

Wire protocol (newline-terminated):

  ircd -> discordd:
    C <token> <guild_id>                          configure and connect
    B <discord_channel_id> <irc_channel>          register channel mapping
    M <channel_id> <nick_pct> :<text_pct>         relay PRIVMSG to Discord
    T <channel_id>                                relay typing indicator

  discordd -> ircd:
    G <guild_name_pct>
    P <channel_id> <user_id> <nick> <msgid> :<text_pct>
    E <channel_id> <msgid> <user_id> <nick> :<text_pct>   message edited
    D <channel_id> <msgid>                                 message deleted
    Y <channel_id> <user_id> <nick>                        typing start
    I <cid> <uid> <nick_pct> :<args_pct>                   !identify relay
    W <level> :<message_pct>      level: D=debug I=info W=warn C=critical
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import ssl
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import unquote as _urlunquote

try:
    import aiohttp
    import websockets
    import websockets.exceptions
    from websockets.asyncio.client import connect as ws_connect
except ImportError as _e:
    sys.exit(
        f"discordd: missing dependency — {_e}\n"
        "Install with: pip3 install 'websockets>=12.0' 'aiohttp>=3.9'"
    )

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DISCORD_GW_URL   = "wss://gateway.discord.gg/?v=10&encoding=json"
DISCORD_API_BASE = "https://discord.com/api/v10"
DISCORD_INTENTS  = (
    1 << 9   |  # GUILD_MESSAGES
    1 << 12  |  # MESSAGE_CONTENT
    1 << 11     # GUILD_MESSAGE_TYPING
)

MAXNICK          = 30
# Exponential reconnect delays in seconds (capped at last entry).
_RECONNECT_DELAYS: List[int] = [1, 2, 5, 10, 30, 60]

# IRC text formatting control codes
_IRC_BOLD      = '\x02'
_IRC_ITALIC    = '\x1d'
_IRC_UNDERLINE = '\x1f'
_IRC_RESET     = '\x0f'

# ---------------------------------------------------------------------------
# Discord markdown → IRC formatting conversion
# ---------------------------------------------------------------------------

# Order matters: code blocks before inline code, bold before italic, etc.
_MD_CODE_BLOCK  = re.compile(r'```(?:\w+\n)?(.*?)```', re.DOTALL)
_MD_CODE_INLINE = re.compile(r'`([^`]+)`')
_MD_BOLD        = re.compile(r'\*\*(.+?)\*\*', re.DOTALL)
_MD_UNDERLINE   = re.compile(r'__(.+?)__', re.DOTALL)
_MD_ITALIC_AST  = re.compile(r'\*(.+?)\*', re.DOTALL)
_MD_ITALIC_UND  = re.compile(r'(?<!\w)_(.+?)_(?!\w)', re.DOTALL)
_MD_STRIKE      = re.compile(r'~~(.+?)~~', re.DOTALL)
_MD_SPOILER     = re.compile(r'\|\|(.+?)\|\|', re.DOTALL)
_MD_MENTION_U   = re.compile(r'<@!?(\d+)>')
_MD_MENTION_C   = re.compile(r'<#(\d+)>')
_MD_MENTION_R   = re.compile(r'<@&(\d+)>')


def discord_md_to_irc(text: str, user_map: Dict[str, str]) -> str:
    """Convert Discord markdown and mention syntax to IRC formatting codes."""
    # Strip code block fences; keep inner content stripped of fence/lang line.
    text = _MD_CODE_BLOCK.sub(lambda m: m.group(1).strip(), text)
    # Bold (**text**) → IRC bold.  Must run before italic (*text*).
    text = _MD_BOLD.sub(_IRC_BOLD + r'\1' + _IRC_BOLD, text)
    # Underline (__text__) → IRC underline.  Must run before italic (_text_).
    text = _MD_UNDERLINE.sub(_IRC_UNDERLINE + r'\1' + _IRC_UNDERLINE, text)
    # Italic (*text* and _text_).
    text = _MD_ITALIC_AST.sub(_IRC_ITALIC + r'\1' + _IRC_ITALIC, text)
    text = _MD_ITALIC_UND.sub(_IRC_ITALIC + r'\1' + _IRC_ITALIC, text)
    # Inline code — strip backticks, keep content verbatim.
    text = _MD_CODE_INLINE.sub(r'\1', text)
    # Strikethrough (~~text~~) — no IRC equivalent; show the text only.
    text = _MD_STRIKE.sub(r'\1', text)
    # Spoilers (||text||) — bracket so IRC users can see the content.
    text = _MD_SPOILER.sub(r'[\1]', text)
    # User mentions: resolve to @nick when known, else @u<id>.
    def _resolve_user(m: re.Match) -> str:
        uid = m.group(1)
        return '@' + user_map.get(uid, f'u{uid}')
    text = _MD_MENTION_U.sub(_resolve_user, text)
    # Channel mentions: map to #<channel-id>.
    text = _MD_MENTION_C.sub(r'#\1', text)
    # Role mentions: generic label (no IRC equivalent for role pings).
    text = _MD_MENTION_R.sub('@role', text)
    return text


# ---------------------------------------------------------------------------
# Percent-encoding helpers (wire protocol: space / newline / CR / % → %XX)
# ---------------------------------------------------------------------------

_ENCODE_CHARS = frozenset(b' \n\r%')


def pct_encode(s: str) -> str:
    """Encode a string for the ophion IPC wire protocol."""
    out: List[str] = []
    for ch in s:
        c = ord(ch)
        if c < 256 and c in _ENCODE_CHARS:
            out.append(f'%{c:02X}')
        else:
            out.append(ch)
    return ''.join(out)


def pct_decode(s: str) -> str:
    """Decode a percent-encoded IPC wire-protocol string."""
    return _urlunquote(s)


# ---------------------------------------------------------------------------
# IRC nick sanitiser
# ---------------------------------------------------------------------------

_NICK_INVALID = re.compile(r'[^A-Za-z0-9_\-\[\]\\`^{|}]')
_NICK_BAD_START = re.compile(r'^[-0-9]')


def sanitise_nick(name: str) -> str:
    """Convert a Discord display name into a valid IRC nick (max 30 chars)."""
    clean = _NICK_INVALID.sub('', name.replace(' ', '_'))
    if not clean:
        return 'Discord_User'
    if _NICK_BAD_START.match(clean):
        clean = '_' + clean
    return clean[:MAXNICK]


# ---------------------------------------------------------------------------
# IPC — async pipe I/O to ircd
# ---------------------------------------------------------------------------

class IrcdPipe:
    """Async read/write wrapper around the two pipe fds to/from ircd."""

    def __init__(self, rfd: int, wfd: int) -> None:
        self._rfd = rfd
        self._wfd = wfd
        self._reader:      Optional[asyncio.StreamReader]  = None
        self._w_transport: Optional[asyncio.BaseTransport] = None

    async def open(self) -> None:
        loop = asyncio.get_running_loop()

        # Read side — create the StreamReader explicitly and pass it to the
        # protocol so we hold a direct reference without touching any private
        # protocol attributes (the _stream_reader accessor changed in 3.10+).
        reader = asyncio.StreamReader()
        proto  = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: proto, os.fdopen(self._rfd, 'rb', 0))
        self._reader = reader

        # Write side — hold only the transport and write directly to it.
        # asyncio.StreamWriter's public constructor requires a running server
        # context in Python ≥ 3.10, so we avoid instantiating it here.
        w_transport, _ = await loop.connect_write_pipe(
            asyncio.BaseProtocol,
            os.fdopen(self._wfd, 'wb', 0),
        )
        self._w_transport = w_transport

    async def readline(self) -> Optional[str]:
        """Read one newline-terminated line; returns None on EOF/error."""
        assert self._reader is not None
        try:
            data = await self._reader.readline()
        except (OSError, asyncio.IncompleteReadError):
            return None
        if not data:
            return None
        return data.decode('utf-8', errors='replace').rstrip('\r\n')

    def writeline(self, line: str) -> None:
        """Write one line (appends newline) to the ircd pipe."""
        assert self._w_transport is not None
        self._w_transport.write((line + '\n').encode('utf-8'))

    def log(self, level: str, msg: str) -> None:
        """Send W <level> :<msg_pct> to ircd.  level: D I W C"""
        # Deliberately never include the token or any secrets in log output.
        self.writeline(f'W {level} :{pct_encode(msg)}')

    async def drain(self) -> None:
        # Transport writes are flushed by the event loop; no explicit drain
        # is needed when writing directly to the asyncio transport.
        pass


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass
class BridgeState:
    token:     str = ''
    guild_id:  str = ''
    chanmap:   Dict[str, str] = field(default_factory=dict)
    users:     Dict[str, str] = field(default_factory=dict)  # uid → nick

    # Gateway session
    session_id:  str   = ''
    resume_url:  str   = ''
    seq:         int   = -1
    hb_interval: float = 45.0   # seconds
    can_resume:  bool  = False

    # Reconnect bookkeeping
    reconnect_attempt: int = 0


# ---------------------------------------------------------------------------
# Discord REST client (connection-pooled, rate-limit-aware)
# ---------------------------------------------------------------------------

class DiscordREST:
    """Async Discord REST client backed by a persistent aiohttp session."""

    def __init__(self, state: BridgeState, pipe: IrcdPipe) -> None:
        self._state   = state
        self._pipe    = pipe
        self._session: Optional[aiohttp.ClientSession] = None
        # Per-resource rate-limit tracking (simplified: global bucket).
        self._rl_remaining: int   = 5
        self._rl_reset_at:  float = 0.0    # monotonic epoch

    def _make_session(self) -> aiohttp.ClientSession:
        connector = aiohttp.TCPConnector(ssl=ssl.create_default_context())
        return aiohttp.ClientSession(
            connector=connector,
            headers={
                # Authorization header uses Bot token — never logged.
                'Authorization': f'Bot {self._state.token}',
                'User-Agent':    'DiscordBot (ophion, 1)',
            },
            timeout=aiohttp.ClientTimeout(total=10),
        )

    async def _session_get(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = self._make_session()
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    async def _wait_rate_limit(self) -> None:
        if self._rl_remaining == 0:
            wait = self._rl_reset_at - time.monotonic()
            if wait > 0.0:
                self._pipe.log('D', f'REST rate-limited — waiting {wait:.1f}s')
                await asyncio.sleep(wait)

    def _parse_rate_limit(self, headers: 'aiohttp.CIMultiDictProxy[str]') -> None:
        remaining = headers.get('X-RateLimit-Remaining')
        reset_after = headers.get('X-RateLimit-Reset-After')
        if remaining is not None:
            self._rl_remaining = int(remaining)
        if reset_after is not None:
            self._rl_reset_at = time.monotonic() + float(reset_after)

    async def send_message(self, channel_id: str, text: str) -> None:
        """POST a message to a Discord channel.  text is truncated to 2000 chars."""
        for attempt in range(3):
            await self._wait_rate_limit()
            session = await self._session_get()
            try:
                async with session.post(
                    f'{DISCORD_API_BASE}/channels/{channel_id}/messages',
                    json={'content': text[:2000]},
                ) as resp:
                    self._parse_rate_limit(resp.headers)
                    if resp.status == 429:
                        data = await resp.json()
                        retry = float(data.get('retry_after', 1.0))
                        self._pipe.log('W',
                            f'REST 429 on send_message — retry in {retry:.1f}s'
                            f' (attempt {attempt + 1}/3)')
                        await asyncio.sleep(retry)
                        continue
                    elif resp.status not in (200, 201):
                        body = await resp.text()
                        self._pipe.log('W',
                            f'REST send_message HTTP {resp.status}: {body[:200]}')
                    return
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                self._pipe.log('W', f'REST send_message failed: {type(exc).__name__}')
                return
        self._pipe.log('W', 'REST send_message gave up after 3 rate-limit retries')

    async def send_typing(self, channel_id: str) -> None:
        """POST a typing indicator to a Discord channel."""
        await self._wait_rate_limit()
        session = await self._session_get()
        try:
            async with session.post(
                f'{DISCORD_API_BASE}/channels/{channel_id}/typing'
            ) as resp:
                self._parse_rate_limit(resp.headers)
                if resp.status == 429:
                    data = await resp.json()
                    retry = float(data.get('retry_after', 1.0))
                    await asyncio.sleep(retry)
        except (aiohttp.ClientError, asyncio.TimeoutError):
            pass   # Typing indicators are best-effort; swallow errors silently.


# ---------------------------------------------------------------------------
# Discord Gateway client
# ---------------------------------------------------------------------------

class DiscordGateway:
    """Manages the Discord Gateway WebSocket connection and dispatch."""

    def __init__(self, state: BridgeState, pipe: IrcdPipe, rest: DiscordREST) -> None:
        self._state = state
        self._pipe  = pipe
        self._rest  = rest
        self._ws: Optional[websockets.asyncio.client.ClientConnection] = None
        self._hb_task: Optional[asyncio.Task[None]] = None

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------

    async def _heartbeat_loop(self) -> None:
        while True:
            await asyncio.sleep(self._state.hb_interval)
            if self._ws is None:
                break
            seq: object = self._state.seq if self._state.seq >= 0 else None
            try:
                await self._ws.send(json.dumps({'op': 1, 'd': seq}))
            except websockets.exceptions.ConnectionClosed:
                break

    def _reset_heartbeat(self, interval_ms: int) -> None:
        if self._hb_task:
            self._hb_task.cancel()
        self._state.hb_interval = interval_ms / 1000.0
        self._hb_task = asyncio.create_task(self._heartbeat_loop())

    # ------------------------------------------------------------------
    # Identify / Resume
    # ------------------------------------------------------------------

    async def _identify(self) -> None:
        assert self._ws is not None
        await self._ws.send(json.dumps({
            'op': 2,
            'd': {
                'token':   self._state.token,
                'intents': DISCORD_INTENTS,
                'properties': {
                    'os':      'linux',
                    'browser': 'ophion',
                    'device':  'ophion',
                },
            },
        }))

    async def _resume(self) -> None:
        assert self._ws is not None
        await self._ws.send(json.dumps({
            'op': 6,
            'd': {
                'token':      self._state.token,
                'session_id': self._state.session_id,
                'seq':        self._state.seq,
            },
        }))

    # ------------------------------------------------------------------
    # Dispatch events
    # ------------------------------------------------------------------

    @staticmethod
    def _author_nick(author: dict) -> str:
        """Resolve display name → sanitised IRC nick from a Discord author dict."""
        name = author.get('global_name') or author.get('username', '')
        return sanitise_nick(name) if name else 'Discord_User'

    @staticmethod
    def _describe_attachments(attachments: list) -> str:
        """Format up to 5 attachments as '[filename: url]' tokens."""
        parts = []
        for att in attachments[:5]:
            name = att.get('filename', 'file')
            url  = att.get('url', '')
            if url:
                parts.append(f'[{name}: {url}]')
        return '  '.join(parts)

    @staticmethod
    def _describe_embeds(embeds: list) -> str:
        """Format up to 3 embeds as '[title: desc — url]' tokens."""
        parts = []
        for emb in embeds[:3]:
            title = (emb.get('title') or '').strip()
            desc  = (emb.get('description') or '')[:120].strip()
            url   = (emb.get('url') or '').strip()
            inner = title
            if desc and desc != inner:
                inner = f'{inner}: {desc}' if inner else desc
            if url and url != inner:
                inner = f'{inner} — {url}' if inner else url
            if inner:
                parts.append(f'[{inner}]')
        return '  '.join(parts)

    def _send_multiline(self, cid: str, uid: str, nick: str, mid: str,
                        text: str) -> None:
        """Send one P line per non-empty text line; at most 10 lines."""
        lines = [ln for ln in text.splitlines() if ln.strip()][:10]
        if not lines:
            lines = ['\u200b']
        for ln in lines:
            self._pipe.writeline('P {} {} {} {} :{}'.format(
                cid, uid, nick, mid, pct_encode(ln)))

    def _handle_dispatch(self, event: str, data: dict) -> None:
        p  = self._pipe
        st = self._state

        if event == 'READY':
            st.session_id = data.get('session_id', '')
            st.resume_url = data.get('resume_gateway_url', '')
            st.can_resume = True
            # Extract guild name from the guilds array if present.
            gname = 'unknown'
            for g in data.get('guilds', []):
                if g.get('id') == st.guild_id:
                    gname = (g.get('properties') or {}).get('name') or \
                            g.get('name', 'unknown')
                    break
            p.writeline(f'G {pct_encode(gname)}')

        elif event == 'MESSAGE_CREATE':
            cid     = data.get('channel_id', '')
            mid     = data.get('id', '')
            content = data.get('content', '')
            author  = data.get('author') or {}

            # Drop messages from bots (prevents bridge loops).
            if author.get('bot'):
                return

            uid  = author.get('id', '0')
            nick = self._author_nick(author)

            # Track user_id → nick for @mention resolution in future messages.
            if uid != '0':
                st.users[uid] = nick

            # Handle !commands — never forwarded to IRC as regular messages.
            if content.startswith('!'):
                if content.startswith('!identify '):
                    p.writeline('I {} {} {} :{}'.format(
                        cid, uid,
                        pct_encode(nick),
                        pct_encode(content[10:]),
                    ))
                return   # All other !commands are silently dropped.

            # Build the displayed text:
            parts: List[str] = []

            # Show replied-to message context.
            ref = data.get('referenced_message')
            if ref:
                ref_author = ref.get('author') or {}
                ref_nick   = self._author_nick(ref_author)
                ref_text   = (ref.get('content') or '')[:80]
                parts.append(f'[reply to {ref_nick}: {ref_text}]')

            # Convert Discord markdown/mentions to IRC formatting codes.
            if content:
                parts.append(discord_md_to_irc(content, st.users))

            # Append attachment descriptions.
            atts = data.get('attachments') or []
            if atts:
                parts.append(self._describe_attachments(atts))

            # Describe stickers.
            stickers = data.get('sticker_items') or []
            for s in stickers[:2]:
                parts.append(f'[sticker: {s.get("name", "?")}]')

            # Embed previews (title, description, url).
            embeds = data.get('embeds') or []
            if embeds:
                embed_text = self._describe_embeds(embeds)
                if embed_text:
                    parts.append(embed_text)

            text = '  '.join(parts) if parts else '\u200b'   # zero-width space
            self._send_multiline(cid, uid, nick, mid, text)

        elif event == 'MESSAGE_UPDATE':
            cid     = data.get('channel_id', '')
            mid     = data.get('id', '')
            content = data.get('content', '')
            if not content:
                return
            author = data.get('author') or {}
            uid    = author.get('id', '0')
            nick   = self._author_nick(author)
            p.writeline('E {} {} {} {} :{}'.format(
                cid, mid, uid, nick,
                pct_encode(discord_md_to_irc(content, st.users))))

        elif event == 'MESSAGE_DELETE':
            cid = data.get('channel_id', '')
            mid = data.get('id', '')
            if cid and mid:
                p.writeline(f'D {cid} {mid}')

        elif event == 'TYPING_START':
            cid    = data.get('channel_id', '')
            uid    = data.get('user_id', '0')
            member = data.get('member') or {}
            user   = member.get('user') or {}
            uname  = (user.get('global_name') or
                      user.get('username') or
                      st.users.get(uid) or
                      f'u{uid}')
            nick   = sanitise_nick(uname)
            p.writeline(f'Y {cid} {uid} {nick}')

        # GUILD_MEMBER_UPDATE, PRESENCE_UPDATE, etc. are intentionally ignored.

    # ------------------------------------------------------------------
    # Receive loop (one connection lifetime)
    # ------------------------------------------------------------------

    async def run_once(self) -> None:
        """Open one WebSocket connection and drive it until it drops."""
        url = (self._state.resume_url
               if self._state.can_resume and self._state.resume_url
               else DISCORD_GW_URL)

        ssl_ctx = ssl.create_default_context()
        async with ws_connect(
            url,
            ssl=ssl_ctx,
            max_size=4 * 1024 * 1024,  # 4 MiB max frame
            ping_interval=None,         # Discord manages heartbeating itself
            close_timeout=5,
        ) as ws:
            self._ws = ws
            self._state.reconnect_attempt = 0
            self._pipe.log('I', f'Connected to Discord Gateway')
            try:
                async for raw in ws:
                    if not isinstance(raw, (str, bytes)):
                        continue
                    try:
                        msg = json.loads(raw)
                    except json.JSONDecodeError:
                        self._pipe.log('W', 'Discarded malformed JSON frame from gateway')
                        continue

                    op  = msg.get('op', -1)
                    seq = msg.get('s')
                    if isinstance(seq, int) and seq > 0:
                        self._state.seq = seq

                    if op == 10:   # Hello
                        ms = (msg.get('d') or {}).get('heartbeat_interval', 45000)
                        self._pipe.log('I', f'Gateway HELLO, heartbeat interval {ms}ms')
                        self._reset_heartbeat(ms)
                        if self._state.can_resume and self._state.session_id:
                            await self._resume()
                        else:
                            await self._identify()

                    elif op == 11:   # Heartbeat ACK — nothing to do
                        pass

                    elif op == 1:    # Server-initiated heartbeat request
                        seq_val: object = (self._state.seq
                                           if self._state.seq >= 0 else None)
                        await ws.send(json.dumps({'op': 1, 'd': seq_val}))

                    elif op == 7:    # Reconnect
                        self._pipe.log('I', 'Gateway requested reconnect')
                        self._state.can_resume = True
                        break

                    elif op == 9:    # Invalid session
                        resumable = bool(msg.get('d'))
                        if not resumable:
                            self._state.session_id = ''
                            self._state.can_resume = False
                        self._pipe.log(
                            'W', f'Invalid session (resumable={resumable})')
                        await asyncio.sleep(5)
                        if resumable and self._state.session_id:
                            await self._resume()
                        else:
                            await self._identify()

                    elif op == 0:    # Dispatch
                        event = msg.get('t', '') or ''
                        self._handle_dispatch(event, msg.get('d') or {})

            except websockets.exceptions.ConnectionClosed as exc:
                self._pipe.log(
                    'W',
                    f'Gateway closed: code={exc.rcvd.code if exc.rcvd else "?"}'
                    f' reason={exc.rcvd.reason[:80] if exc.rcvd else ""}',
                )
            finally:
                if self._hb_task:
                    self._hb_task.cancel()
                    self._hb_task = None
                self._ws = None

    async def disconnect(self) -> None:
        if self._hb_task:
            self._hb_task.cancel()
            self._hb_task = None
        if self._ws:
            try:
                await self._ws.close()
            except Exception:
                pass
            self._ws = None


# ---------------------------------------------------------------------------
# ircd command dispatcher
# ---------------------------------------------------------------------------

class IrcdCommandHandler:
    """Parse and dispatch commands arriving from ircd over the pipe."""

    def __init__(
        self,
        state: BridgeState,
        pipe:  IrcdPipe,
        rest:  DiscordREST,
        gw:    DiscordGateway,
    ) -> None:
        self._state = state
        self._pipe  = pipe
        self._rest  = rest
        self._gw    = gw
        self._gw_task: Optional[asyncio.Task[None]] = None

    def _start_gateway(self) -> None:
        if self._gw_task and not self._gw_task.done():
            self._gw_task.cancel()
        self._gw_task = asyncio.create_task(self._gateway_driver())

    async def _gateway_driver(self) -> None:
        """Reconnect loop: run_once() + exponential backoff on failure."""
        while True:
            attempt = self._state.reconnect_attempt
            try:
                await self._gw.run_once()
            except Exception as exc:
                self._pipe.log('W', f'Gateway driver error: {type(exc).__name__}: {exc}')

            if not self._state.token:
                # Token was cleared by a new C command — stop the driver.
                break

            delay = _RECONNECT_DELAYS[
                min(attempt, len(_RECONNECT_DELAYS) - 1)
            ]
            self._state.reconnect_attempt = attempt + 1
            self._pipe.log('I', f'Reconnecting in {delay}s (attempt {attempt + 1})')
            await asyncio.sleep(delay)

    async def handle(self, line: str) -> None:
        if not line:
            return

        cmd, _, rest = line.partition(' ')

        if cmd == 'C':
            # C <token> <guild_id>
            # Security: validate token shape — non-empty, no whitespace.
            parts = rest.split(' ', 1)
            if len(parts) < 2:
                self._pipe.log('W', 'Malformed C command (missing guild_id)')
                return
            token, guild_id = parts[0], parts[1]
            if not token or not guild_id or any(c in token for c in ' \n\r\t'):
                self._pipe.log('W', 'Malformed C command (invalid token)')
                return

            self._state.token    = token
            self._state.guild_id = guild_id
            self._state.chanmap.clear()
            self._state.session_id = ''
            self._state.can_resume = False
            self._state.reconnect_attempt = 0

            await self._gw.disconnect()
            await self._rest.close()
            self._start_gateway()

        elif cmd == 'B':
            # B <discord_channel_id> <irc_channel>
            parts = rest.split(' ', 1)
            if len(parts) < 2:
                return
            discord_cid, irc_chan = parts[0], parts[1]
            if discord_cid and irc_chan:
                self._state.chanmap[discord_cid] = irc_chan

        elif cmd == 'M':
            # M <channel_id> <nick_pct> :<text_pct>
            parts = rest.split(' ', 2)
            if len(parts) < 3:
                return
            cid, nick_pct, text_raw = parts
            nick = pct_decode(nick_pct)
            text = pct_decode(text_raw.lstrip(':'))
            asyncio.create_task(
                self._rest.send_message(cid, f'**{nick}**: {text}')
            )

        elif cmd == 'T':
            # T <channel_id>
            cid = rest.strip()
            if cid:
                asyncio.create_task(self._rest.send_typing(cid))

        else:
            self._pipe.log('D', f'Unknown command from ircd: {cmd!r}')


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def _amain() -> None:
    ifd_s = os.getenv('IFD')
    ofd_s = os.getenv('OFD')
    if not ifd_s or not ofd_s:
        sys.exit('discordd: not meant to be run directly\n')

    ifd = int(ifd_s)
    ofd = int(ofd_s)

    # Close all fds except our two pipe fds before anything else.
    # This mirrors the C version's fd-cleanup on startup.
    maxfd = int(os.getenv('MAXFD', '256'))
    for fd in range(3, maxfd):
        if fd not in (ifd, ofd):
            try:
                os.close(fd)
            except OSError:
                pass

    # Redirect stdin/stdout/stderr to /dev/null.
    try:
        dn = os.open('/dev/null', os.O_RDWR)
        for stdfd in (0, 1, 2):
            if stdfd not in (ifd, ofd):
                os.dup2(dn, stdfd)
        if dn > 2:
            os.close(dn)
    except OSError:
        pass

    # Ignore SIGPIPE — write errors are handled per-operation.
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    pipe  = IrcdPipe(ifd, ofd)
    await pipe.open()

    state = BridgeState()
    rest  = DiscordREST(state, pipe)
    gw    = DiscordGateway(state, pipe, rest)
    cmd   = IrcdCommandHandler(state, pipe, rest, gw)

    pipe.log('I', 'discordd (python) started, awaiting configuration')
    await pipe.drain()

    # Main read loop — drives the entire daemon from ircd commands.
    while True:
        line = await pipe.readline()
        if line is None:
            # Parent closed the pipe — exit cleanly.
            await rest.close()
            await gw.disconnect()
            return
        await cmd.handle(line)
        await pipe.drain()


def main() -> None:
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
