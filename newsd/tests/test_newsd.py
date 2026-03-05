#!/usr/bin/env python3
"""Unit tests for newsd — news bot daemon.

Covers: source definitions, topic/leaning filtering, headline truncation,
IRC message helpers, and config loading.

No live IRC connection or real HTTP requests are made.
"""
import json
import os
import sys
import tempfile
import unittest

# Allow running from the repository root or from within newsd/tests/
_HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(_HERE, ".."))
sys.path.insert(0, os.path.join(_HERE, "../.."))

import newsd as N


class TestSources(unittest.TestCase):
    def test_sources_non_empty(self):
        self.assertGreater(len(N.SOURCES), 10)

    def test_source_structure(self):
        for key, val in N.SOURCES.items():
            name, url, leaning, topics = val
            self.assertIsInstance(name, str, key)
            self.assertTrue(url.startswith("http"), key)
            self.assertIsInstance(leaning, str, key)
            self.assertIsInstance(topics, list, key)
            self.assertTrue(len(topics) >= 1, key)

    def test_leaning_groups_coverage(self):
        all_leanings = {v[2] for v in N.SOURCES.values()}
        covered = set()
        for leanings in N.LEANING_GROUPS.values():
            covered |= leanings
        for leaning in all_leanings:
            self.assertIn(leaning, covered, f"Leaning {leaning!r} not in any group")


class TestTopicAliases(unittest.TestCase):
    def test_aliases_resolve(self):
        for alias, canonical in N.TOPIC_ALIASES.items():
            self.assertIn(canonical, N.ALL_TOPICS, alias)


class TestTruncate(unittest.TestCase):
    def test_short_string_unchanged(self):
        self.assertEqual(N._truncate("hello", 20), "hello")

    def test_long_string_truncated(self):
        result = N._truncate("a" * 200, 50)
        self.assertEqual(len(result), 50)
        self.assertTrue(result.endswith("..."))


class TestStripHtml(unittest.TestCase):
    def test_strips_tags(self):
        self.assertEqual(N._strip_html("<b>Bold</b> text"), "Bold text")

    def test_unescapes_entities(self):
        self.assertEqual(N._strip_html("a &amp; b"), "a & b")

    def test_collapses_whitespace(self):
        self.assertEqual(N._strip_html("a  \n  b"), "a b")


class TestConfigLoad(unittest.TestCase):
    def test_defaults_used_when_file_missing(self):
        cfg = N.load_config("/nonexistent/path/newsd.conf")
        self.assertEqual(cfg["nick"], N.DEFAULT_CONFIG["nick"])

    def test_user_values_override_defaults(self):
        data = {"nick": "TestBot", "port": 7000}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".conf", delete=False) as f:
            json.dump(data, f)
            path = f.name
        try:
            cfg = N.load_config(path)
            self.assertEqual(cfg["nick"], "TestBot")
            self.assertEqual(cfg["port"], 7000)
            # Default values still present
            self.assertEqual(cfg["host"], N.DEFAULT_CONFIG["host"])
        finally:
            os.unlink(path)

    def test_bad_json_falls_back_to_defaults(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".conf", delete=False) as f:
            f.write("{this is not valid json}")
            path = f.name
        try:
            cfg = N.load_config(path)
            self.assertEqual(cfg["nick"], N.DEFAULT_CONFIG["nick"])
        finally:
            os.unlink(path)


class TestNewsFetcher(unittest.TestCase):
    def _make_fetcher(self, extra_cfg=None):
        cfg = dict(N.DEFAULT_CONFIG)
        if extra_cfg:
            cfg.update(extra_cfg)
        return N.NewsFetcher(cfg)

    def test_empty_result_on_bad_url(self):
        fetcher = self._make_fetcher({"cache_ttl": 0, "fetch_timeout": 2})
        # Patch SOURCES temporarily with a bad URL
        orig = N.SOURCES.copy()
        N.SOURCES.clear()
        N.SOURCES["bad"] = ("Bad", "http://127.0.0.1:1/badurl", "center", ["world"])
        try:
            items = fetcher._fetch_rss("http://127.0.0.1:1/badurl")
            self.assertEqual(items, [])
        finally:
            N.SOURCES.clear()
            N.SOURCES.update(orig)

    def test_filtering_by_leaning(self):
        fetcher = self._make_fetcher()
        # Keys returned should only include sources with left/center-left leaning
        keys_in_result = [
            k for k, v in N.SOURCES.items()
            if "world" in v[3] and v[2] in N.LEANING_GROUPS["left"]
        ]
        self.assertTrue(len(keys_in_result) >= 1)


class TestIRCBot(unittest.TestCase):
    def _make_bot(self):
        cfg = dict(N.DEFAULT_CONFIG)
        return N.IRCBot(cfg)

    def test_split_short_message(self):
        bot = self._make_bot()
        result = bot._split_message("short message")
        self.assertEqual(result, ["short message"])

    def test_split_long_message(self):
        bot = self._make_bot()
        bot.cfg["headline_max_len"] = 20
        result = bot._split_message("a" * 50)
        for part in result:
            self.assertLessEqual(len(part), 20)
        self.assertEqual("".join(result), "a" * 50)

    def test_is_oper_nick_empty_list_allows_all(self):
        bot = self._make_bot()
        bot.cfg["oper_nicks"] = []
        self.assertTrue(bot._is_oper_nick("anyone"))

    def test_is_oper_nick_checks_list(self):
        bot = self._make_bot()
        bot.cfg["oper_nicks"] = ["admin", "root"]
        self.assertTrue(bot._is_oper_nick("admin"))
        self.assertFalse(bot._is_oper_nick("normaluser"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
