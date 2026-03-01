#!/usr/bin/env python3
"""
Unit tests for discordd.py pure-Python helpers.

Tests the codec and dispatch logic without requiring a live Discord connection.
Run:  python3 -m pytest discordd/tests/test_discordd.py
  or: python3 discordd/tests/test_discordd.py
"""
import asyncio
import sys
import os
import unittest

# ---------------------------------------------------------------------------
# Import the module under test.  The file lives two levels up from here.
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# Stub out the third-party deps so the module loads without them installed.
import types as _types

for _name in ('aiohttp', 'websockets', 'websockets.exceptions',
              'websockets.asyncio', 'websockets.asyncio.client'):
    if _name not in sys.modules:
        sys.modules[_name] = _types.ModuleType(_name)

# Provide the symbols discordd.py imports from websockets.
_wse = sys.modules['websockets.exceptions']
if not hasattr(_wse, 'ConnectionClosed'):
    class _CC(Exception):
        rcvd = None
    _wse.ConnectionClosed = _CC  # type: ignore[attr-defined]

_wsc = sys.modules['websockets.asyncio.client']
if not hasattr(_wsc, 'connect'):
    def _connect(*a, **kw): pass  # type: ignore[misc]
    _wsc.connect = _connect  # type: ignore[attr-defined]

import discordd as dd


# ---------------------------------------------------------------------------
# pct_encode / pct_decode
# ---------------------------------------------------------------------------

class TestPctCodec(unittest.TestCase):

    def test_plain_passthrough(self):
        self.assertEqual(dd.pct_encode('hello'), 'hello')

    def test_space_encoded(self):
        enc = dd.pct_encode('hello world')
        self.assertEqual(enc, 'hello%20world')
        self.assertNotIn(' ', enc)

    def test_roundtrip_space(self):
        enc = dd.pct_encode('hello world')
        self.assertEqual(dd.pct_decode(enc), 'hello world')

    def test_percent_encoded(self):
        enc = dd.pct_encode('100%')
        self.assertEqual(enc, '100%25')
        self.assertEqual(dd.pct_decode(enc), '100%')

    def test_newline_encoded(self):
        enc = dd.pct_encode('line1\nline2\r\n')
        self.assertNotIn('\n', enc)
        self.assertNotIn('\r', enc)
        self.assertEqual(dd.pct_decode(enc), 'line1\nline2\r\n')

    def test_empty_string(self):
        self.assertEqual(dd.pct_encode(''), '')
        self.assertEqual(dd.pct_decode(''), '')

    def test_unicode_passthrough(self):
        # Unicode outside the encode-set passes through unchanged.
        self.assertEqual(dd.pct_encode('café'), 'café')

    def test_realistic_message(self):
        msg = 'Hello <@123456>! How are you?'
        enc = dd.pct_encode(msg)
        self.assertNotIn(' ', enc)
        self.assertEqual(dd.pct_decode(enc), msg)


# ---------------------------------------------------------------------------
# sanitise_nick
# ---------------------------------------------------------------------------

class TestSanitiseNick(unittest.TestCase):

    def test_plain_ascii(self):
        self.assertEqual(dd.sanitise_nick('alice'), 'alice')

    def test_space_becomes_underscore(self):
        self.assertEqual(dd.sanitise_nick('some user'), 'some_user')

    def test_leading_digit_prefixed(self):
        nick = dd.sanitise_nick('1stUser')
        self.assertEqual(nick[0], '_')

    def test_leading_dash_prefixed(self):
        nick = dd.sanitise_nick('-Bot')
        self.assertEqual(nick[0], '_')

    def test_irc_special_chars_preserved(self):
        self.assertEqual(dd.sanitise_nick('user[away]'), 'user[away]')
        self.assertEqual(dd.sanitise_nick('op^er'), 'op^er')

    def test_all_invalid_fallback(self):
        # Purely non-ASCII bytes with no valid IRC nick chars.
        nick = dd.sanitise_nick('\u00e9\u00e8\u00ea')
        self.assertEqual(nick, 'Discord_User')

    def test_empty_fallback(self):
        self.assertEqual(dd.sanitise_nick(''), 'Discord_User')

    def test_max_length(self):
        long_name = 'a' * 100
        nick = dd.sanitise_nick(long_name)
        self.assertLessEqual(len(nick), 30)

    def test_unicode_stripped(self):
        # Only ASCII IRC-safe chars survive; emoji have no IRC equivalent.
        nick = dd.sanitise_nick('user\U0001F600name')
        self.assertNotIn('\U0001F600', nick)
        self.assertGreater(len(nick), 0)


# ---------------------------------------------------------------------------
# DiscordGateway._handle_dispatch (via a lightweight fake state + pipe)
# ---------------------------------------------------------------------------

class _FakePipe:
    """Records writeline calls for assertions."""
    def __init__(self):
        self.lines = []

    def writeline(self, line: str) -> None:
        self.lines.append(line)

    def log(self, level: str, msg: str) -> None:
        pass   # Suppress log output during tests.


def _make_gw():
    """Return a DiscordGateway wired to a FakePipe."""
    state = dd.BridgeState(token='tok', guild_id='111')
    pipe  = _FakePipe()
    rest  = dd.DiscordREST(state, pipe)
    gw    = dd.DiscordGateway(state, pipe, rest)
    return gw, state, pipe


class TestHandleDispatch(unittest.TestCase):

    def test_ready_emits_G(self):
        gw, state, pipe = _make_gw()
        state.guild_id = '999'
        gw._handle_dispatch('READY', {
            'session_id': 'sid1',
            'resume_gateway_url': 'wss://resume.example',
            'guilds': [{'id': '999', 'name': 'Test Guild', 'properties': {}}],
        })
        self.assertEqual(state.session_id, 'sid1')
        self.assertTrue(state.can_resume)
        self.assertTrue(any(l.startswith('G ') for l in pipe.lines))

    def test_message_create_emits_P(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'Hello!',
            'author':     {'id': 'u1', 'username': 'alice', 'bot': False},
        })
        self.assertTrue(any(l.startswith('P ch1 ') for l in pipe.lines))

    def test_message_create_bot_dropped(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'I am a bot',
            'author':     {'id': 'b1', 'username': 'BotUser', 'bot': True},
        })
        # No P line should be emitted for bots.
        self.assertFalse(any(l.startswith('P ') for l in pipe.lines))

    def test_identify_command_emits_I(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg2',
            'content':    '!identify MyAccount MyPassword',
            'author':     {'id': 'u2', 'username': 'bob'},
        })
        self.assertTrue(any(l.startswith('I ch1 ') for l in pipe.lines))
        # Must not also emit a P line.
        self.assertFalse(any(l.startswith('P ') for l in pipe.lines))

    def test_other_bang_command_dropped(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg3',
            'content':    '!ban someone',
            'author':     {'id': 'u3', 'username': 'carol'},
        })
        self.assertFalse(any(l.startswith('P ') or l.startswith('I ') for l in pipe.lines))

    def test_message_update_emits_E(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_UPDATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'Edited text',
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        self.assertTrue(any(l.startswith('E ch1 ') for l in pipe.lines))

    def test_message_update_no_content_ignored(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_UPDATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    '',
        })
        self.assertFalse(any(l.startswith('E ') for l in pipe.lines))

    def test_message_delete_emits_D(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_DELETE', {
            'channel_id': 'ch1',
            'id':         'msg1',
        })
        self.assertFalse(any(l.startswith('E ') or l.startswith('P ') for l in pipe.lines))
        self.assertTrue(any(l.startswith('D ch1 ') for l in pipe.lines))

    def test_typing_start_emits_Y(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('TYPING_START', {
            'channel_id': 'ch1',
            'user_id':    'u5',
            'member':     {'user': {'username': 'dave'}},
        })
        self.assertTrue(any(l.startswith('Y ch1 ') for l in pipe.lines))

    def test_attachment_in_message(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id':  'ch1',
            'id':          'msg4',
            'content':     'Check this out',
            'author':      {'id': 'u1', 'username': 'alice'},
            'attachments': [{'filename': 'photo.png',
                             'url': 'https://cdn.discordapp.com/abc.png'}],
        })
        p_line = next(l for l in pipe.lines if l.startswith('P '))
        decoded = dd.pct_decode(p_line.split(':', 1)[1])
        self.assertIn('photo.png', decoded)

    def test_reply_context_in_message(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg5',
            'content':    'I agree',
            'author':     {'id': 'u2', 'username': 'bob'},
            'referenced_message': {
                'content': 'Original thought',
                'author':  {'id': 'u1', 'username': 'alice'},
            },
        })
        p_line = next(l for l in pipe.lines if l.startswith('P '))
        decoded = dd.pct_decode(p_line.split(':', 1)[1])
        self.assertIn('reply to', decoded)
        self.assertIn('alice', decoded)


# ---------------------------------------------------------------------------
# IrcdCommandHandler input validation (async)
# ---------------------------------------------------------------------------

class TestCommandHandler(unittest.IsolatedAsyncioTestCase):

    def _make_handler(self):
        state = dd.BridgeState()
        pipe  = _FakePipe()
        rest  = dd.DiscordREST(state, pipe)
        gw    = dd.DiscordGateway(state, pipe, rest)
        handler = dd.IrcdCommandHandler(state, pipe, rest, gw)
        return handler, state, pipe

    async def test_C_sets_token(self):
        h, state, pipe = self._make_handler()
        await h.handle('C mytoken 123456789')
        self.assertEqual(state.token, 'mytoken')
        self.assertEqual(state.guild_id, '123456789')

    async def test_C_malformed_no_guild(self):
        h, state, pipe = self._make_handler()
        await h.handle('C tokenonly')
        self.assertEqual(state.token, '')   # unchanged — command rejected

    async def test_C_token_with_tab_rejected(self):
        h, state, pipe = self._make_handler()
        # A tab embedded in the token field is a whitespace injection attempt.
        await h.handle('C tok\t123 guildid')
        self.assertEqual(state.token, '')

    async def test_B_registers_channel(self):
        h, state, pipe = self._make_handler()
        await h.handle('B 987654321 #general')
        self.assertEqual(state.chanmap.get('987654321'), '#general')

    async def test_empty_line_ignored(self):
        h, state, pipe = self._make_handler()
        await h.handle('')   # must not raise

    async def test_unknown_command_logged(self):
        h, state, pipe = self._make_handler()
        await h.handle('Z something weird')
        # No crash; the pipe may have received a D-level log.


# ---------------------------------------------------------------------------
# Wire protocol field-count verification
# ---------------------------------------------------------------------------

class TestWireProtocol(unittest.TestCase):
    """Verify that formatted wire lines have the correct field structure."""

    def _split(self, line: str):
        """Minimal IRC-style tokeniser matching ircd's op_string_to_array."""
        tokens = []
        p = line.lstrip()
        while p:
            if p.startswith(':'):
                tokens.append(p[1:])
                break
            tok, _, p = p.partition(' ')
            tokens.append(tok)
            p = p.lstrip()
        return tokens

    def test_P_format(self):
        line = 'P 987654321 111222333 alice abc123 :Hello%20world'
        t = self._split(line)
        self.assertEqual(len(t), 6)
        self.assertEqual(t[0], 'P')
        self.assertEqual(t[5], 'Hello%20world')

    def test_E_format(self):
        line = 'E 987654321 abc123 111222333 alice :Edited%20text'
        t = self._split(line)
        self.assertEqual(len(t), 6)
        self.assertEqual(t[0], 'E')

    def test_Y_format(self):
        line = 'Y 987654321 111222333 alice'
        t = self._split(line)
        self.assertEqual(len(t), 4)
        self.assertEqual(t[0], 'Y')

    def test_D_format(self):
        line = 'D 987654321 abc123'
        t = self._split(line)
        self.assertEqual(len(t), 3)
        self.assertEqual(t[0], 'D')

    def test_G_format(self):
        line = 'G My%20Server'
        t = self._split(line)
        self.assertEqual(len(t), 2)
        self.assertEqual(t[0], 'G')


if __name__ == '__main__':
    unittest.main(verbosity=2)
