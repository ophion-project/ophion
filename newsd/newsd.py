#!/usr/bin/env python3
"""newsd — News Bot network service for Ophion IRC.

newsd is a standalone async IRC client daemon that acts as a protected
network service, fetching news from dozens of RSS feeds and delivering
headlines to IRC channels on demand or on a scheduled timer.

Quick start
-----------
  1. Install:   pip3 install feedparser          (optional but recommended)
  2. Edit:      <prefix>/etc/newsd.conf  (installed automatically)
  3. Run:       newsd

Usage
-----
    newsd [/path/to/newsd.conf]

Config file is searched in order:
    <prefix>/etc/newsd.conf   (next to the bin/ directory where newsd lives)
    /etc/ophion/newsd.conf    (legacy / system-wide fallback)
    ~/.config/ophion/newsd.conf
    ./newsd.conf

See doc/newsd.conf.example for every option with full documentation.

Commands (in channel or PM)
---------------------------
    !news [topic] [leaning] [source]
        Fetch headlines.
        topic   : world, us, politics, tech, science, business, finance,
                  sports, health, environment, climate, entertainment
        leaning : left, center-left, center, center-right, right, libertarian
        source  : ap, reuters, bbc, npr, cnn, fox, nytimes, wapo, wsj,
                  bloomberg, guardian, aljazeera, techcrunch, ars, wired,
                  espn, nature, propublica, intercept, reason, ...

    !sources [topic|leaning]   — list available source keys
    !newshelp                  — show usage
    !newsjoin #channel         — make bot join a channel (oper only)
    !newsleave #channel        — make bot leave a channel (oper only)

Examples
--------
    !news                     → 5 world headlines from balanced sources
    !news tech                → TechCrunch, Ars Technica, Wired, etc.
    !news politics left       → NPR, Guardian, The Intercept
    !news us right            → Fox News, NY Post
    !news bbc                 → BBC only
    !sources environment      → list environment-topic sources

Features
--------
* 35+ RSS sources covering the full political spectrum
* Auto-rejoins channels after a kick (service-like protection)
* SASL PLAIN authentication (identifies nick and opers up in one step)
* Timer-based auto-posting to configured channels
* Per-feed caching with configurable TTL
* feedparser support with stdlib XML fallback when not installed
* Exponential reconnect backoff (5 s → 300 s)
"""

from __future__ import annotations

import asyncio
import base64
import html
import json
import logging
import os
import re
import signal
import sys
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Optional feedparser
# ---------------------------------------------------------------------------

try:
    import feedparser
    _HAS_FEEDPARSER = True
except ImportError:
    _HAS_FEEDPARSER = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [newsd] %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("newsd")

# ---------------------------------------------------------------------------
# News sources
# ---------------------------------------------------------------------------
# Each entry: (display_name, rss_url, political_leaning, [topics])
#
# Political leanings: "left", "center-left", "center", "center-right",
#                     "right", "libertarian"
#
# Topics: world, us, politics, tech, science, business, finance,
#         sports, health, environment, climate, entertainment, uk, europe

SOURCES: Dict[str, Tuple[str, str, str, List[str]]] = {
    # ---------- Centre / Centrist ----------
    "ap":          ("AP News",         "https://feeds.apnews.com/rss/apf-topnews",
                    "center",          ["world", "us", "politics"]),
    "reuters":     ("Reuters",         "https://feeds.reuters.com/reuters/topNews",
                    "center",          ["world", "business", "tech"]),
    "bbc":         ("BBC World",       "https://feeds.bbci.co.uk/news/rss.xml",
                    "center",          ["world", "uk", "politics"]),
    "aljazeera":   ("Al Jazeera",      "https://www.aljazeera.com/xml/rss/all.xml",
                    "center",          ["world", "politics"]),
    "politico":    ("Politico",        "https://www.politico.com/rss/politicopicks.xml",
                    "center",          ["us", "politics", "europe"]),
    "thehill":     ("The Hill",        "https://thehill.com/feed/",
                    "center",          ["us", "politics"]),
    "ars":         ("Ars Technica",    "https://feeds.arstechnica.com/arstechnica/index",
                    "center",          ["tech", "science"]),
    "wired":       ("Wired",           "https://www.wired.com/feed/rss",
                    "center",          ["tech", "science"]),
    "espn":        ("ESPN",            "https://www.espn.com/espn/rss/news",
                    "center",          ["sports"]),
    "sciencedaily":("ScienceDaily",    "https://www.sciencedaily.com/rss/all.xml",
                    "center",          ["science", "health", "environment"]),

    # ---------- Centre-Left ----------
    "npr":         ("NPR",             "https://feeds.npr.org/1001/rss.xml",
                    "center-left",     ["us", "world", "politics"]),
    "cnn":         ("CNN",             "http://rss.cnn.com/rss/cnn_topstories.rss",
                    "center-left",     ["us", "world", "politics"]),
    "nytimes":     ("NY Times",        "https://rss.nytimes.com/services/xml/rss/nyt/World.xml",
                    "center-left",     ["world", "us", "politics"]),
    "nytimes_us":  ("NY Times US",     "https://rss.nytimes.com/services/xml/rss/nyt/HomePage.xml",
                    "center-left",     ["us", "politics"]),
    "wapo":        ("Washington Post", "https://feeds.washingtonpost.com/rss/world",
                    "center-left",     ["world", "us", "politics"]),
    "abcnews":     ("ABC News",        "https://feeds.abcnews.com/abcnews/topstories",
                    "center-left",     ["us", "world"]),
    "cbsnews":     ("CBS News",        "https://www.cbsnews.com/latest/rss/main",
                    "center-left",     ["us", "world"]),
    "nbcnews":     ("NBC News",        "https://feeds.nbcnews.com/nbcnews/public/news",
                    "center-left",     ["us", "world"]),
    "theatlantic": ("The Atlantic",    "https://www.theatlantic.com/feed/all/",
                    "center-left",     ["us", "world", "politics", "science"]),
    "propublica":  ("ProPublica",      "https://www.propublica.org/feeds/propublica/main",
                    "center-left",     ["us", "politics"]),
    "techcrunch":  ("TechCrunch",      "https://techcrunch.com/feed/",
                    "center-left",     ["tech", "business"]),
    "guardian":    ("The Guardian",    "https://www.theguardian.com/world/rss",
                    "center-left",     ["world", "politics", "environment", "uk"]),
    "guardian_us": ("Guardian US",     "https://www.theguardian.com/us-news/rss",
                    "center-left",     ["us", "politics"]),
    "guardian_env":("Guardian Env",    "https://www.theguardian.com/environment/rss",
                    "center-left",     ["environment", "climate"]),
    "climatenews": ("Climate Home",    "https://www.climatechangenews.com/feed/",
                    "center-left",     ["environment", "climate"]),
    "healthline":  ("Healthline",      "https://www.healthline.com/rss/news",
                    "center-left",     ["health"]),

    # ---------- Centre-Right ----------
    "wsj":         ("Wall St. Journal","https://feeds.content.dowjones.io/public/rss/mw_topstories",
                    "center-right",    ["business", "finance", "us"]),
    "bloomberg":   ("Bloomberg",       "https://feeds.bloomberg.com/markets/news.rss",
                    "center-right",    ["finance", "business", "world"]),
    "economist":   ("The Economist",   "https://www.economist.com/the-world-this-week/rss.xml",
                    "center-right",    ["world", "business", "finance"]),
    "ft":          ("Financial Times", "https://www.ft.com/rss/home/uk",
                    "center-right",    ["finance", "business", "world"]),

    # ---------- Left ----------
    "intercept":   ("The Intercept",   "https://theintercept.com/feed/?rss",
                    "left",            ["us", "politics", "world"]),
    "motherjones": ("Mother Jones",    "https://www.motherjones.com/feed/",
                    "left",            ["us", "politics", "environment"]),

    # ---------- Right ----------
    "fox":         ("Fox News",        "https://feeds.foxnews.com/foxnews/latest",
                    "right",           ["us", "politics", "world"]),
    "nypost":      ("NY Post",         "https://nypost.com/feed/",
                    "right",           ["us", "politics"]),

    # ---------- Libertarian ----------
    "reason":      ("Reason",          "https://reason.com/feed/",
                    "libertarian",     ["us", "politics"]),

    # ---------- Science / Health specialty ----------
    "nature":      ("Nature",          "https://www.nature.com/subjects/news.rss",
                    "center",          ["science"]),
    "newscientist":("New Scientist",   "https://www.newscientist.com/feed/home/",
                    "center",          ["science", "tech", "environment"]),
    "medscape":    ("Medscape",        "https://www.medscape.com/rss/medscapemedical.xml",
                    "center",          ["health"]),
}

# Political leaning → set of leaning labels
LEANING_GROUPS = {
    "left":         {"left", "center-left"},
    "liberal":      {"left", "center-left"},
    "progressive":  {"left", "center-left"},
    "center":       {"center"},
    "centrist":     {"center"},
    "neutral":      {"center"},
    "unbiased":     {"center"},
    "center-left":  {"center-left"},
    "center-right": {"center-right"},
    "right":        {"right", "center-right", "libertarian"},
    "conservative": {"right", "center-right"},
    "libertarian":  {"libertarian"},
    "all":          set(SOURCES.keys()),   # resolved later
}

# All known topics
ALL_TOPICS = {
    "world", "us", "usa", "politics", "tech", "technology", "science",
    "business", "finance", "economy", "sports", "health", "medical",
    "environment", "climate", "entertainment", "uk", "europe",
}

TOPIC_ALIASES = {
    "usa":         "us",
    "technology":  "tech",
    "medical":     "health",
    "economy":     "finance",
    "climate":     "environment",
}

# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

DEFAULT_CONFIG: dict = {
    # IRC connection
    "host":          "127.0.0.1",
    "port":          6667,
    "ssl":           False,
    "nick":          "NewsBot",
    "user":          "newsbot",
    "realname":      "Ophion News Service",
    "password":      "",            # IRC server password (PASS command)

    # SASL PLAIN authentication (Ophion operator block or services account)
    # sasl_account: the operator block name (or services account) to log in as.
    # sasl_pass:    the password for that block.
    # On success, Ophion automatically opers up the bot at connect time.
    "sasl_account":  "",
    "sasl_pass":     "",

    # Service protection
    "autojoin":      [],            # channels to join at startup
    "rejoin_on_kick":True,          # automatically rejoin after a kick
    "rejoin_delay":  3,             # seconds to wait before rejoining

    # News delivery
    "command_prefix":    "!",
    "max_headlines":     5,         # max headlines per command
    "headline_max_len":  120,       # max chars per headline line
    "auto_post_interval":0,         # 0 = disabled; seconds between auto-posts
    "auto_post_channels":[],        # channels to auto-post to
    "auto_post_topic":   "world",   # topic for auto-posts
    "auto_post_sources": [],        # [] = all sources for the topic

    # Fetch settings
    "fetch_timeout":     15,        # HTTP timeout in seconds
    "cache_ttl":         300,       # seconds to cache a feed
    "max_items_per_feed":10,        # max items to store per feed

    # Logging
    "log_level":         "INFO",
    "log_file":          "",        # "" = stderr only
}

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class FeedCache:
    items: List[dict] = field(default_factory=list)
    fetched_at: float = 0.0

# ---------------------------------------------------------------------------
# IRC helpers
# ---------------------------------------------------------------------------

_IRC_MAX_LINE = 510   # bytes, excluding CRLF


def _enc(s: str) -> bytes:
    return (s + "\r\n").encode("utf-8", errors="replace")


def _strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit - 3] + "..."


# ---------------------------------------------------------------------------
# News fetcher
# ---------------------------------------------------------------------------

class NewsFetcher:
    def __init__(self, cfg: dict):
        self._cfg   = cfg
        self._cache: Dict[str, FeedCache] = {}

    def _fetch_rss(self, url: str) -> List[dict]:
        """Fetch and parse an RSS/Atom feed.  Returns a list of item dicts."""
        ttl = self._cfg["cache_ttl"]
        now = time.time()
        cached = self._cache.get(url)
        if cached and now - cached.fetched_at < ttl:
            return cached.items

        items: List[dict] = []
        try:
            if _HAS_FEEDPARSER:
                feed = feedparser.parse(url, request_headers={
                    "User-Agent": "Ophion-NewsBot/1.0 (+https://ophion.irc)",
                    "Accept": "application/rss+xml,application/atom+xml,application/xml,text/xml"
                })
                for entry in feed.entries[:self._cfg["max_items_per_feed"]]:
                    title = _strip_html(getattr(entry, "title", "") or "")
                    link  = getattr(entry, "link", "") or ""
                    items.append({"title": title, "link": link})
            else:
                # Fallback: minimal XML parsing without feedparser
                req = urllib.request.Request(url, headers={
                    "User-Agent": "Ophion-NewsBot/1.0"
                })
                with urllib.request.urlopen(req, timeout=self._cfg["fetch_timeout"]) as resp:
                    data = resp.read().decode("utf-8", errors="replace")

                # Extract <title> and <link> pairs (simple regex, handles both RSS and Atom)
                title_re = re.compile(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", re.S)
                link_re  = re.compile(r"<link>(https?://[^<]+)</link>", re.S)
                titles = title_re.findall(data)[1:]   # skip feed title
                links  = link_re.findall(data)
                for i, title in enumerate(titles[:self._cfg["max_items_per_feed"]]):
                    title = _strip_html(title).strip()
                    link  = links[i] if i < len(links) else ""
                    if title:
                        items.append({"title": title, "link": link})
        except Exception as exc:
            log.debug("Feed fetch error %s: %s", url, exc)

        self._cache[url] = FeedCache(items=items, fetched_at=now)
        return items

    def get_headlines(
        self,
        topic: str = "world",
        source_filter: Optional[str] = None,
        leaning_filter: Optional[str] = None,
        limit: int = 5,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> List[Tuple[str, str, str]]:
        """Return up to *limit* headline tuples: (source_name, title, link).

        topic          — topic keyword (world, us, tech, etc.)
        source_filter  — specific source key (e.g. "bbc") or None for all
        leaning_filter — political leaning filter key or None for all
        """
        topic = TOPIC_ALIASES.get(topic, topic)

        # Determine which source keys to query
        if source_filter and source_filter in SOURCES:
            keys = [source_filter]
        else:
            # Filter by topic
            keys = [k for k, (_, _, _, topics) in SOURCES.items()
                    if topic in topics or topic == "world"]

            # Filter by political leaning
            if leaning_filter:
                allowed_leanings = LEANING_GROUPS.get(leaning_filter, set())
                if allowed_leanings:
                    keys = [k for k in keys
                            if SOURCES[k][2] in allowed_leanings]

        results: List[Tuple[str, str, str]] = []
        seen_titles: Set[str] = set()

        for key in keys:
            if len(results) >= limit:
                break
            name, url, _leaning, _topics = SOURCES[key]
            items = self._fetch_rss(url)
            for item in items:
                if len(results) >= limit:
                    break
                title = item["title"]
                norm  = re.sub(r"\W+", "", title.lower())[:60]
                if norm and norm not in seen_titles:
                    seen_titles.add(norm)
                    results.append((name, title, item.get("link", "")))

        return results


# ---------------------------------------------------------------------------
# IRC connection state
# ---------------------------------------------------------------------------

class IRCBot:
    def __init__(self, cfg: dict):
        self.cfg     = cfg
        self.fetcher = NewsFetcher(cfg)
        self.nick    = cfg["nick"]

        self._reader: Optional[asyncio.StreamReader]  = None
        self._writer: Optional[asyncio.StreamWriter]  = None
        self._registered = False
        self._channels: Set[str] = set()
        self._pending_rejoin: Dict[str, asyncio.Task] = {}

    # ------------------------------------------------------------------
    # Low-level send
    # ------------------------------------------------------------------

    def _send(self, line: str):
        if self._writer is None:
            return
        raw = _enc(line)
        if len(raw) > _IRC_MAX_LINE + 2:
            raw = raw[:_IRC_MAX_LINE] + b"\r\n"
        log.debug(">> %s", line)
        self._writer.write(raw)

    # ------------------------------------------------------------------
    # IRC message helpers
    # ------------------------------------------------------------------

    def _privmsg(self, target: str, text: str):
        for part in self._split_message(text):
            self._send(f"PRIVMSG {target} :{part}")

    def _notice(self, target: str, text: str):
        self._send(f"NOTICE {target} :{text}")

    def _join(self, channel: str):
        self._send(f"JOIN {channel}")
        self._channels.add(channel.lower())

    def _part(self, channel: str, reason: str = ""):
        self._send(f"PART {channel} :{reason}")
        self._channels.discard(channel.lower())

    def _split_message(self, text: str) -> List[str]:
        limit = self.cfg["headline_max_len"]
        if len(text) <= limit:
            return [text]
        parts = []
        while text:
            parts.append(text[:limit])
            text = text[limit:]
        return parts

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    async def connect(self):
        host = self.cfg["host"]
        port = self.cfg["port"]
        use_ssl = self.cfg["ssl"]

        ssl_ctx = None
        if use_ssl:
            import ssl as _ssl
            ssl_ctx = _ssl.create_default_context()

        log.info("Connecting to %s:%d …", host, port)
        self._reader, self._writer = await asyncio.open_connection(
            host, port, ssl=ssl_ctx
        )
        log.info("Connected.")

        # Registration — request SASL capability before sending NICK/USER so
        # Ophion can authenticate and oper-up the bot before 001.
        use_sasl = bool(self.cfg.get("sasl_account") and self.cfg.get("sasl_pass"))
        if use_sasl:
            self._send("CAP REQ :sasl")
        if self.cfg.get("password"):
            self._send(f"PASS :{self.cfg['password']}")
        self._send(f"NICK {self.nick}")
        self._send(f"USER {self.cfg['user']} 0 * :{self.cfg['realname']}")
        # CAP END is sent after SASL completes (or immediately if no SASL)
        if not use_sasl:
            self._send("CAP END")

    async def run_once(self):
        """Run a single connection session until the server disconnects."""
        await self.connect()
        try:
            async for line in self._iter_lines():
                await self._handle_line(line)
        except asyncio.IncompleteReadError:
            log.warning("Server closed connection.")
        except Exception as exc:
            log.error("Connection error: %s", exc)
        finally:
            if self._writer:
                self._writer.close()
                try:
                    await self._writer.wait_closed()
                except Exception:
                    pass
            self._registered = False
            self._channels.clear()

    async def _iter_lines(self):
        """Async generator yielding decoded IRC lines."""
        buf = b""
        while True:
            chunk = await self._reader.read(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line_bytes, buf = buf.split(b"\n", 1)
                line = line_bytes.rstrip(b"\r").decode("utf-8", errors="replace")
                if line:
                    log.debug("<< %s", line)
                    yield line

    # ------------------------------------------------------------------
    # Line dispatcher
    # ------------------------------------------------------------------

    async def _handle_line(self, line: str):
        # Parse: [:prefix] COMMAND [params...] [:trailing]
        prefix = ""
        if line.startswith(":"):
            prefix, _, line = line[1:].partition(" ")

        parts = line.split(" ", 1)
        command = parts[0].upper()
        rest    = parts[1] if len(parts) > 1 else ""

        # Trailing
        if " :" in rest:
            params_str, _, trailing = rest.partition(" :")
            params = params_str.split() + [trailing]
        else:
            params = rest.split()
            trailing = params[-1] if params else ""

        # Dispatch
        if command == "PING":
            self._send(f"PONG :{trailing}")

        elif command == "CAP":
            # params: <nick> <subcommand> [:<caps>]
            subcmd = params[1].upper() if len(params) > 1 else ""
            if subcmd == "ACK" and "sasl" in trailing.lower():
                self._send("AUTHENTICATE PLAIN")
            elif subcmd == "NAK":
                log.warning("SASL not supported by server; proceeding without auth.")
                self._send("CAP END")

        elif command == "AUTHENTICATE":
            # Server sends "AUTHENTICATE +" meaning "send credentials now"
            if trailing == "+" or params[0] == "+":
                account = self.cfg.get("sasl_account", "")
                passwd  = self.cfg.get("sasl_pass", "")
                # SASL PLAIN: \0account\0password
                payload = base64.b64encode(
                    f"\0{account}\0{passwd}".encode()
                ).decode()
                self._send(f"AUTHENTICATE {payload}")

        elif command == "903":  # RPL_SASLSUCCESS
            log.info("SASL authentication successful.")
            self._send("CAP END")

        elif command in ("904", "905", "906", "907"):  # SASL failure
            log.error("SASL authentication failed (%s): %s", command, trailing)
            self._send("CAP END")

        elif command in ("001", "RPL_WELCOME"):
            await self._on_welcome()

        elif command == "433":   # ERR_NICKNAMEINUSE
            self.nick += "_"
            self._send(f"NICK {self.nick}")

        elif command == "KICK":
            # params: channel nick :reason
            if len(params) >= 2:
                channel = params[0]
                kicked  = params[1]
                if kicked.lower() == self.nick.lower():
                    await self._on_kicked(channel)

        elif command == "PRIVMSG":
            if len(params) >= 2:
                target  = params[0]
                text    = params[-1]
                nick_src = prefix.split("!")[0] if "!" in prefix else prefix
                await self._on_privmsg(nick_src, target, text)

        elif command == "ERROR":
            log.warning("Server ERROR: %s", trailing)

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    async def _on_welcome(self):
        """Called when server sends 001 RPL_WELCOME."""
        log.info("Registered as %s.", self.nick)
        self._registered = True

        # Set user modes: invisible, server notices
        self._send(f"MODE {self.nick} +iw")

        # SASL auth (and oper-up) happened during CAP negotiation before 001;
        # no post-welcome IDENTIFY or OPER needed.

        # Join configured channels
        for ch in self.cfg.get("autojoin", []):
            self._join(ch)

        # Start auto-post timer if configured
        if self.cfg.get("auto_post_interval", 0) > 0:
            asyncio.ensure_future(self._auto_post_loop())

    async def _on_kicked(self, channel: str):
        """Handle being kicked from a channel."""
        log.info("Kicked from %s.", channel)
        self._channels.discard(channel.lower())
        if self.cfg.get("rejoin_on_kick", True):
            delay = self.cfg.get("rejoin_delay", 3)
            log.info("Rejoining %s in %ds …", channel, delay)
            await asyncio.sleep(delay)
            self._join(channel)

    async def _on_privmsg(self, nick: str, target: str, text: str):
        """Handle an incoming PRIVMSG."""
        prefix = self.cfg.get("command_prefix", "!")
        if not text.startswith(prefix):
            return

        # Determine reply target (channel or nick for PMs)
        reply_to = target if target.startswith(("#", "&")) else nick

        parts    = text[len(prefix):].split(None, 3)
        cmd      = parts[0].lower() if parts else ""

        if cmd in ("news", "headlines", "headline"):
            await self._cmd_news(reply_to, parts[1:])

        elif cmd == "sources":
            await self._cmd_sources(reply_to, parts[1:])

        elif cmd == "newshelp":
            await self._cmd_help(reply_to)

        elif cmd == "newsjoin" and self._is_oper_nick(nick):
            if len(parts) >= 2:
                self._join(parts[1])

        elif cmd == "newsleave" and self._is_oper_nick(nick):
            if len(parts) >= 2:
                self._part(parts[1], "Left by operator request.")

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    async def _cmd_news(self, reply_to: str, args: List[str]):
        """`!news [topic] [leaning] [source]`"""
        topic   = "world"
        leaning = None
        source  = None

        for arg in args:
            arg_lower = arg.lower()
            if arg_lower in TOPIC_ALIASES:
                topic = TOPIC_ALIASES[arg_lower]
            elif arg_lower in ALL_TOPICS:
                topic = arg_lower
            elif arg_lower in LEANING_GROUPS:
                leaning = arg_lower
            elif arg_lower in SOURCES:
                source = arg_lower

        limit = self.cfg.get("max_headlines", 5)
        self._privmsg(reply_to, f"\x02[News: {topic.title()}]\x02 Fetching …")

        try:
            headlines = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.fetcher.get_headlines(
                    topic=topic, source_filter=source,
                    leaning_filter=leaning, limit=limit
                )
            )
        except Exception as exc:
            log.error("Fetch error: %s", exc)
            self._privmsg(reply_to, "\x02[News]\x02 Error fetching headlines.")
            return

        if not headlines:
            self._privmsg(reply_to, "\x02[News]\x02 No headlines found for that query.")
            return

        for src_name, title, link in headlines:
            title = _truncate(title, self.cfg.get("headline_max_len", 120))
            if link:
                self._privmsg(reply_to, f"[\x02{src_name}\x02] {title} — {link}")
            else:
                self._privmsg(reply_to, f"[\x02{src_name}\x02] {title}")
            await asyncio.sleep(0.4)   # small delay to avoid flood

    async def _cmd_sources(self, reply_to: str, args: List[str]):
        """`!sources [topic|leaning]`"""
        filter_key = args[0].lower() if args else None
        if filter_key and filter_key in LEANING_GROUPS:
            allowed = LEANING_GROUPS[filter_key]
            relevant = [(k, v) for k, v in SOURCES.items()
                        if v[2] in allowed]
        elif filter_key and filter_key in ALL_TOPICS:
            topic = TOPIC_ALIASES.get(filter_key, filter_key)
            relevant = [(k, v) for k, v in SOURCES.items()
                        if topic in v[3]]
        else:
            relevant = list(SOURCES.items())

        names = ", ".join(f"{v[0]} ({k})" for k, v in relevant[:20])
        self._privmsg(reply_to, f"\x02Available sources:\x02 {names}")

    async def _cmd_help(self, reply_to: str):
        """`!newshelp` — show usage."""
        p = self.cfg.get("command_prefix", "!")
        help_lines = [
            f"\x02{p}news [topic] [leaning] [source]\x02 — fetch headlines",
            f"  Topics: world us politics tech science business finance sports health environment",
            f"  Leaning: left center-left center center-right right libertarian",
            f"  Sources: ap reuters bbc npr cnn fox nytimes wsj bloomberg guardian aljazeera …",
            f"\x02{p}sources [topic|leaning]\x02 — list available sources",
            f"\x02{p}newshelp\x02 — show this help",
        ]
        for line in help_lines:
            self._privmsg(reply_to, line)
            await asyncio.sleep(0.3)

    def _is_oper_nick(self, nick: str) -> bool:
        """Simple placeholder — in production wire up to an oper list."""
        oper_nicks = self.cfg.get("oper_nicks", [])
        return nick in oper_nicks or not oper_nicks

    # ------------------------------------------------------------------
    # Auto-post
    # ------------------------------------------------------------------

    async def _auto_post_loop(self):
        interval = self.cfg.get("auto_post_interval", 0)
        channels = self.cfg.get("auto_post_channels", [])
        topic    = self.cfg.get("auto_post_topic", "world")
        limit    = min(self.cfg.get("max_headlines", 5), 3)

        while self._registered:
            await asyncio.sleep(interval)
            if not self._registered:
                break
            try:
                headlines = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: self.fetcher.get_headlines(topic=topic, limit=limit)
                )
            except Exception as exc:
                log.error("Auto-post fetch error: %s", exc)
                continue

            for ch in channels:
                if ch.lower() not in self._channels:
                    continue
                self._privmsg(ch, f"\x02[Auto-news: {topic.title()}]\x02")
                for src_name, title, link in headlines:
                    title = _truncate(title, self.cfg.get("headline_max_len", 120))
                    msg = f"[\x02{src_name}\x02] {title}"
                    if link:
                        msg += f" — {link}"
                    self._privmsg(ch, msg)
                    await asyncio.sleep(0.5)


# (LinkBot removed — use the m_news.py in-process module for a service-protected
#  news bot that runs inside the ircd and introduces a proper pseudo-client
#  with umode +S.  newsd.py remains a standalone IRC-client daemon for cases
#  where an external process is preferred.)


# ---------------------------------------------------------------------------
# Main / reconnect loop
# ---------------------------------------------------------------------------

async def main_loop(cfg: dict):
    _DELAYS = [5, 10, 30, 60, 120, 300]
    attempt = 0
    while True:
        bot = IRCBot(cfg)
        try:
            await bot.run_once()
        except Exception as exc:
            log.error("Unhandled exception: %s", exc, exc_info=True)

        delay = _DELAYS[min(attempt, len(_DELAYS) - 1)]
        log.info("Reconnecting in %ds …", delay)
        await asyncio.sleep(delay)
        attempt += 1


def load_config(path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path) as f:
            user_cfg = json.load(f)
        cfg.update(user_cfg)
        log.info("Config loaded from %s", path)
    except FileNotFoundError:
        log.warning("Config file %s not found; using defaults.", path)
    except json.JSONDecodeError as exc:
        log.error("Bad JSON in config %s: %s", path, exc)
    return cfg


def main():
    # Locate config file
    if len(sys.argv) > 1:
        conf_path = sys.argv[1]
    else:
        # Prefer <prefix>/etc/newsd.conf (next to the bin/ that holds this script).
        # This works for any install prefix: /usr/local, /home/user/ophion, etc.
        _bin_dir   = os.path.dirname(os.path.abspath(__file__))
        _prefix_cf = os.path.normpath(os.path.join(_bin_dir, "..", "etc", "newsd.conf"))
        candidates = [
            _prefix_cf,
            "/etc/ophion/newsd.conf",
            os.path.expanduser("~/.config/ophion/newsd.conf"),
            "./newsd.conf",
        ]
        conf_path = next((p for p in candidates if os.path.exists(p)), candidates[-1])

    cfg = load_config(conf_path)

    # Configure logging
    level = getattr(logging, cfg.get("log_level", "INFO").upper(), logging.INFO)
    logging.getLogger().setLevel(level)
    if cfg.get("log_file"):
        fh = logging.FileHandler(cfg["log_file"])
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [newsd] %(levelname)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        logging.getLogger().addHandler(fh)

    if not _HAS_FEEDPARSER:
        log.warning("feedparser not installed — using basic XML fallback.")
        log.warning("Install with: pip3 install feedparser")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_signal():
        log.info("Caught signal — shutting down.")
        loop.stop()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _handle_signal)
        except NotImplementedError:
            pass  # Windows

    try:
        loop.run_until_complete(main_loop(cfg))
    except KeyboardInterrupt:
        pass
    finally:
        loop.close()
        log.info("newsd stopped.")


if __name__ == "__main__":
    main()
