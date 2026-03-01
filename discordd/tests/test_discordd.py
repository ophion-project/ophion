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


# ---------------------------------------------------------------------------
# discord_md_to_irc
# ---------------------------------------------------------------------------

class TestDiscordMdToIrc(unittest.TestCase):

    def test_plain_text_unchanged(self):
        self.assertEqual(dd.discord_md_to_irc('hello world', {}), 'hello world')

    def test_bold(self):
        result = dd.discord_md_to_irc('**bold**', {})
        self.assertIn('\x02', result)
        self.assertIn('bold', result)
        self.assertNotIn('**', result)

    def test_italic_asterisk(self):
        result = dd.discord_md_to_irc('*italic*', {})
        self.assertIn('\x1d', result)
        self.assertNotIn('*', result)

    def test_italic_underscore(self):
        result = dd.discord_md_to_irc('_italic_', {})
        self.assertIn('\x1d', result)
        self.assertNotIn('_italic_', result)

    def test_underline(self):
        result = dd.discord_md_to_irc('__under__', {})
        self.assertIn('\x1f', result)
        self.assertIn('under', result)

    def test_bold_and_italic_combined(self):
        result = dd.discord_md_to_irc('**bold** and *italic*', {})
        self.assertIn('\x02', result)
        self.assertIn('\x1d', result)
        self.assertIn('bold', result)
        self.assertIn('italic', result)

    def test_strikethrough_text_kept(self):
        result = dd.discord_md_to_irc('~~strike~~', {})
        self.assertIn('strike', result)
        self.assertNotIn('~~', result)

    def test_spoiler_bracketed(self):
        result = dd.discord_md_to_irc('||secret||', {})
        self.assertIn('[secret]', result)
        self.assertNotIn('||', result)

    def test_inline_code_strips_backticks(self):
        result = dd.discord_md_to_irc('`code here`', {})
        self.assertEqual(result, 'code here')

    def test_code_block_stripped(self):
        result = dd.discord_md_to_irc('```python\nprint("hi")\n```', {})
        self.assertNotIn('```', result)
        self.assertIn('print', result)

    def test_code_block_no_lang(self):
        result = dd.discord_md_to_irc('```plain text```', {})
        self.assertNotIn('```', result)
        self.assertIn('plain text', result)

    def test_user_mention_resolved(self):
        result = dd.discord_md_to_irc('<@123>', {'123': 'alice'})
        self.assertIn('@alice', result)
        self.assertNotIn('<@', result)

    def test_user_mention_bang_form(self):
        result = dd.discord_md_to_irc('<@!456>', {'456': 'bob'})
        self.assertIn('@bob', result)

    def test_user_mention_fallback(self):
        result = dd.discord_md_to_irc('<@789>', {})
        self.assertIn('@u789', result)

    def test_channel_mention(self):
        result = dd.discord_md_to_irc('<#999>', {})
        self.assertIn('#999', result)
        self.assertNotIn('<#', result)

    def test_role_mention(self):
        result = dd.discord_md_to_irc('<@&111>', {})
        self.assertIn('@role', result)
        self.assertNotIn('<@&', result)

    def test_no_mutation_of_user_map(self):
        user_map = {'1': 'alice'}
        dd.discord_md_to_irc('<@1> <@2>', user_map)
        self.assertEqual(user_map, {'1': 'alice'})


# ---------------------------------------------------------------------------
# DiscordGateway._describe_embeds
# ---------------------------------------------------------------------------

class TestDescribeEmbeds(unittest.TestCase):

    def test_title_only(self):
        result = dd.DiscordGateway._describe_embeds([{'title': 'My Title'}])
        self.assertIn('My Title', result)

    def test_title_and_url(self):
        result = dd.DiscordGateway._describe_embeds(
            [{'title': 'Click here', 'url': 'https://example.com'}])
        self.assertIn('Click here', result)
        self.assertIn('https://example.com', result)

    def test_description_only(self):
        result = dd.DiscordGateway._describe_embeds([{'description': 'Some text'}])
        self.assertIn('Some text', result)

    def test_title_and_description(self):
        result = dd.DiscordGateway._describe_embeds(
            [{'title': 'T', 'description': 'D'}])
        self.assertIn('T', result)
        self.assertIn('D', result)

    def test_empty_embed_skipped(self):
        result = dd.DiscordGateway._describe_embeds([{}])
        self.assertEqual(result, '')

    def test_max_three_embeds(self):
        embeds = [{'title': f'E{i}'} for i in range(5)]
        result = dd.DiscordGateway._describe_embeds(embeds)
        self.assertIn('E0', result)
        self.assertIn('E2', result)
        self.assertNotIn('E3', result)

    def test_empty_list(self):
        self.assertEqual(dd.DiscordGateway._describe_embeds([]), '')


# ---------------------------------------------------------------------------
# User tracking and @mention resolution
# ---------------------------------------------------------------------------

class TestUserTracking(unittest.TestCase):

    def test_message_create_tracks_user(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'Hello!',
            'author':     {'id': '100', 'username': 'alice', 'bot': False},
        })
        self.assertEqual(state.users.get('100'), 'alice')

    def test_bot_not_tracked(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'beep boop',
            'author':     {'id': '200', 'username': 'BotUser', 'bot': True},
        })
        self.assertNotIn('200', state.users)

    def test_mention_resolved_in_message(self):
        gw, state, pipe = _make_gw()
        state.users['99'] = 'bob'
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg2',
            'content':    'Hey <@99>!',
            'author':     {'id': '100', 'username': 'alice'},
        })
        p_line = next(l for l in pipe.lines if l.startswith('P '))
        decoded = dd.pct_decode(p_line.split(':', 1)[1])
        self.assertIn('@bob', decoded)

    def test_unknown_mention_uses_fallback(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg3',
            'content':    'Hello <@999>!',
            'author':     {'id': '100', 'username': 'alice'},
        })
        p_line = next(l for l in pipe.lines if l.startswith('P '))
        decoded = dd.pct_decode(p_line.split(':', 1)[1])
        self.assertIn('@u999', decoded)

    def test_typing_falls_back_to_user_map(self):
        gw, state, pipe = _make_gw()
        state.users['42'] = 'carol'
        gw._handle_dispatch('TYPING_START', {
            'channel_id': 'ch1',
            'user_id':    '42',
            'member':     {},   # No user sub-object — should fall back to users map.
        })
        y_line = next(l for l in pipe.lines if l.startswith('Y '))
        self.assertIn('carol', y_line)


# ---------------------------------------------------------------------------
# Multi-line message splitting
# ---------------------------------------------------------------------------

class TestMultilineMessages(unittest.TestCase):

    def test_single_line_emits_one_P(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'single line',
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        p_lines = [l for l in pipe.lines if l.startswith('P ch1 ')]
        self.assertEqual(len(p_lines), 1)

    def test_multiline_emits_multiple_P(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'line one\nline two\nline three',
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        p_lines = [l for l in pipe.lines if l.startswith('P ch1 ')]
        self.assertEqual(len(p_lines), 3)

    def test_max_ten_lines(self):
        gw, state, pipe = _make_gw()
        content = '\n'.join(f'line {i}' for i in range(15))
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    content,
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        p_lines = [l for l in pipe.lines if l.startswith('P ch1 ')]
        self.assertLessEqual(len(p_lines), 10)

    def test_embed_in_message(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    'Check this',
            'author':     {'id': 'u1', 'username': 'alice'},
            'embeds':     [{'title': 'My Embed', 'url': 'https://example.com'}],
        })
        p_lines = [l for l in pipe.lines if l.startswith('P ch1 ')]
        all_text = ' '.join(dd.pct_decode(l.split(':', 1)[1]) for l in p_lines)
        self.assertIn('My Embed', all_text)

    def test_bold_in_message(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_CREATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    '**important**',
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        p_line = next(l for l in pipe.lines if l.startswith('P ch1 '))
        decoded = dd.pct_decode(p_line.split(':', 1)[1])
        self.assertIn('\x02', decoded)
        self.assertIn('important', decoded)

    def test_edit_applies_markdown(self):
        gw, state, pipe = _make_gw()
        gw._handle_dispatch('MESSAGE_UPDATE', {
            'channel_id': 'ch1',
            'id':         'msg1',
            'content':    '**edited bold**',
            'author':     {'id': 'u1', 'username': 'alice'},
        })
        e_line = next(l for l in pipe.lines if l.startswith('E ch1 '))
        decoded = dd.pct_decode(e_line.split(':', 1)[1])
        self.assertIn('\x02', decoded)
        self.assertIn('edited bold', decoded)


if __name__ == '__main__':
    unittest.main(verbosity=2)
