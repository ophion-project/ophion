"""
python_modules/m_news.py — in-process news bot module for Ophion.

Runs inside the ircd process (no external daemon or IRC connection required).
Fetches RSS/Atom headlines in background threads, caches them, and delivers
them to channels in response to commands or on an auto-post timer.

Load with:   /modload m_news.py
Unload with: /modunload m_news.py

Commands (in channel or PM)
---------------------------
  !news [topic] [leaning] [source]
      Fetch headlines.  topic: world, us, politics, tech, science,
      business, finance, sports, health, environment, entertainment.
      leaning: left, center-left, center, center-right, right.
      source: any key from !sources (e.g. ap, bbc, reuters, ars).

  !sources [filter]
      List available source keys, optionally filtered by topic/leaning.

  !newshelp
      Show usage summary in channel.

Configuration (set at the top of this file or override in CONF below)
----------------------------------------------------------------------
  CONF["service_nick"]       — displayed sender nick (default: NewsBot)
  CONF["command_prefix"]     — trigger prefix (default: !)
  CONF["max_headlines"]      — max headlines per request (default: 5)
  CONF["auto_post_interval"] — seconds between auto-posts (0 = off)
  CONF["auto_post_channels"] — list of channels to auto-post to
  CONF["auto_post_topic"]    — topic for auto-posts (default: world)
  CONF["cache_ttl"]          — seconds to cache a feed (default: 300)
  CONF["fetch_timeout"]      — HTTP timeout in seconds (default: 15)
"""

from __future__ import annotations

import html
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

import ophion

description = "In-process news bot — delivers RSS/Atom headlines to channels"
version     = "1.1"

# ---------------------------------------------------------------------------
# Configuration — edit these values or override at runtime via CONF
# ---------------------------------------------------------------------------

CONF: dict = {
    "service_nick":       "NewsBot",        # sender shown in channel
    "service_user":       "newsbot",        # IRC username part
    "service_host":       "services.local", # hostname shown in /whois
    "service_realname":   "Ophion News Service",
    "service_channels":   [],               # channels the bot auto-joins on load
    "command_prefix":     "!",
    "max_headlines":      5,
    "auto_post_interval": 0,                # 0 = disabled; seconds
    "auto_post_channels": [],               # e.g. ["#news", "#world"]
    "auto_post_topic":    "world",
    "cache_ttl":          300,              # seconds to reuse cached results
    "fetch_timeout":      15,
}

# ---------------------------------------------------------------------------
# News sources
# ---------------------------------------------------------------------------

SOURCES: Dict[str, Tuple[str, str, str, List[str]]] = {
    "ap":      ("AP News",      "https://feeds.apnews.com/rss/apf-topnews",           "center",      ["world", "us", "politics"]),
    "reuters": ("Reuters",      "https://feeds.reuters.com/reuters/topNews",           "center",      ["world", "business"]),
    "bbc":     ("BBC World",    "https://feeds.bbci.co.uk/news/rss.xml",               "center",      ["world", "uk"]),
    "ars":     ("Ars Technica", "https://feeds.arstechnica.com/arstechnica/index",     "center",      ["tech", "science"]),
    "npr":     ("NPR",          "https://feeds.npr.org/1001/rss.xml",                  "center-left", ["us", "world"]),
    "espn":    ("ESPN",         "https://www.espn.com/espn/rss/news",                  "center",      ["sports"]),
}

# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

_cache: Dict[str, dict] = {}    # source_key → {"headlines": [...], "fetched_at": float}
_bot = None                     # ophion.PseudoClient (set in modinit)
_cache_lock = threading.Lock()

# ---------------------------------------------------------------------------
# RSS / Atom parser helpers
# ---------------------------------------------------------------------------

_NS = {"atom": "http://www.w3.org/2005/Atom"}


def _strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    return html.unescape(text).strip()


def _parse_feed(xml_bytes: bytes) -> List[str]:
    """Return a list of headline strings from raw RSS/Atom XML bytes."""
    headlines = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return headlines

    # RSS 2.0 — <item><title>
    for item in root.iter("item"):
        t = item.findtext("title") or ""
        t = _strip_html(t)
        if t and t not in headlines:
            headlines.append(t)

    # Atom — <entry><title>
    if not headlines:
        for entry in root.iter("{http://www.w3.org/2005/Atom}entry"):
            t = entry.findtext("{http://www.w3.org/2005/Atom}title") or ""
            t = _strip_html(t)
            if t and t not in headlines:
                headlines.append(t)

    return headlines


def _fetch_source(key: str) -> List[str]:
    """Fetch and parse one source, returning headline list (may be empty).

    Uses curl via subprocess to avoid SSL library conflicts between the ircd
    binary (wolfSSL) and Python's ssl module (OpenSSL).
    """
    name, url, _leaning, _topics = SOURCES[key]
    timeout = CONF["fetch_timeout"]
    try:
        result = subprocess.run(
            [
                "curl", "-fsSL",
                "--max-time", str(timeout),
                "-A", "Ophion-NewsBot/1.0",
                "--max-filesize", "524288",   # 512 KB cap
                url,
            ],
            capture_output=True,
            timeout=timeout + 5,
        )
        if result.returncode != 0:
            stderr = result.stderr.decode(errors="replace").strip()[:200]
            raise RuntimeError(f"curl exit {result.returncode}: {stderr}")
        return _parse_feed(result.stdout)
    except Exception as exc:
        ophion.log(f"m_news: fetch {key} ({url}): {exc}")
        return []


def _get_headlines(keys: List[str], limit: int) -> List[str]:
    """
    Return up to *limit* cached headlines across the given source keys.
    Each key whose cache is stale is refreshed in a background thread; the
    function returns whatever is already cached (may be empty on first call).
    """
    now = time.monotonic()
    ttl = CONF["cache_ttl"]
    to_refresh = []

    with _cache_lock:
        for key in keys:
            entry = _cache.get(key)
            if entry is None or now - entry["fetched_at"] > ttl:
                to_refresh.append(key)

    # Kick off background refreshes for stale entries
    for key in to_refresh:
        _refresh_key(key)

    # Collect from cache (best-effort; may be empty if not yet fetched)
    results: List[str] = []
    with _cache_lock:
        for key in keys:
            entry = _cache.get(key)
            if entry:
                results.extend(entry["headlines"])

    # Deduplicate preserving order
    seen: set = set()
    unique: List[str] = []
    for h in results:
        if h not in seen:
            seen.add(h)
            unique.append(h)

    return unique[:limit]


def _refresh_key(key: str) -> None:
    """Fetch *key* in a background thread and update the cache."""
    def _worker():
        headlines = _fetch_source(key)
        with _cache_lock:
            _cache[key] = {"headlines": headlines, "fetched_at": time.monotonic()}
    t = threading.Thread(target=_worker, name=f"news-fetch-{key}", daemon=True)
    t.start()


def _refresh_all() -> None:
    """Refresh all sources in background threads (called by the timer)."""
    for key in SOURCES:
        _refresh_key(key)


# ---------------------------------------------------------------------------
# Determine source keys for a query
# ---------------------------------------------------------------------------

def _resolve_keys(topic: Optional[str], leaning: Optional[str],
                  source: Optional[str]) -> List[str]:
    if source and source in SOURCES:
        return [source]

    leanings = {"left", "center-left", "center", "center-right", "right"}

    if topic or leaning:
        return [
            k for k, (_, _, src_lean, src_topics) in SOURCES.items()
            if (not topic  or topic  in src_topics) and
               (not leaning or leaning == src_lean or
                (leaning == "left" and src_lean in ("left", "center-left")) or
                (leaning == "right" and src_lean in ("right", "center-right")))
        ] or list(SOURCES.keys())[:6]

    # Default: world-topic sources
    return [k for k, (_, _, _, topics) in SOURCES.items() if "world" in topics][:8]


# ---------------------------------------------------------------------------
# Sending helpers
# ---------------------------------------------------------------------------

def _send_to(target_name: str, text: str) -> None:
    """Send a PRIVMSG from the NewsBot pseudo-client to a channel or user."""
    global _bot
    if _bot is not None:
        _bot.privmsg(target_name, text)
        return
    # Fallback: spoof the prefix directly (used if pseudo-client creation failed)
    prefix = f"{CONF['service_nick']}!{CONF['service_user']}@{ophion.me.name}"
    ch = ophion.find_channel(target_name)
    if ch:
        ch.send(f":{prefix} PRIVMSG {target_name} :{text}")
    else:
        client = ophion.find_named_client(target_name)
        if client:
            client.send(f":{prefix} PRIVMSG {target_name} :{text}")


# ---------------------------------------------------------------------------
# Command parsing
# ---------------------------------------------------------------------------

HELP_LINES = [
    "NewsBot commands (prefix: {prefix})",
    "  {p}news [topic] [leaning] [source]  — fetch headlines",
    "  {p}sources [topic/leaning]          — list available sources",
    "  {p}newshelp                         — this message",
    "Topics: world us politics tech science business finance sports health environment",
    "Leanings: left center-left center center-right right",
]

OPER_HELP_LINES = [
    "NewsBot oper commands (send as PM to {nick}):",
    "  {p}newsjoin <#channel>   — join a channel",
    "  {p}newspart <#channel>   — leave a channel",
]


def _handle_news_command(reply_to: str, args: List[str]) -> None:
    topic = leaning = source = None
    leanings = {"left", "center-left", "center", "center-right", "right"}
    for a in args:
        a_low = a.lower()
        if a_low in leanings:
            leaning = a_low
        elif a_low in SOURCES:
            source = a_low
        else:
            topic = a_low

    keys = _resolve_keys(topic, leaning, source)
    limit = CONF["max_headlines"]
    headlines = _get_headlines(keys, limit)

    if not headlines:
        _send_to(reply_to, "No headlines available yet — fetching now, try again in a moment.")
        return

    label = source or topic or "world"
    _send_to(reply_to, f"Top {len(headlines)} headlines [{label}]:")
    for i, h in enumerate(headlines, 1):
        _send_to(reply_to, f"  {i}. {h}")


def _handle_sources_command(reply_to: str, args: List[str]) -> None:
    filt = args[0].lower() if args else None
    matching = [
        f"{k} ({name}, {lean}, topics: {','.join(topics)})"
        for k, (name, _, lean, topics) in sorted(SOURCES.items())
        if not filt or filt in topics or filt == lean or filt in lean
    ]
    if not matching:
        _send_to(reply_to, f"No sources match '{filt}'.")
        return
    _send_to(reply_to, f"{len(matching)} sources{' matching ' + filt if filt else ''}:")
    for line in matching[:20]:      # cap at 20 to avoid flood
        _send_to(reply_to, f"  {line}")


# ---------------------------------------------------------------------------
# Hook: privmsg_channel — respond to !news commands
# ---------------------------------------------------------------------------

@ophion.hook("privmsg_channel")
def on_privmsg_channel(data):
    text = data.text or ""
    prefix = CONF["command_prefix"]
    if not text.startswith(prefix):
        return

    chptr = data.chptr
    source_p = data.source_p
    if chptr is None or source_p is None:
        return

    reply_to = chptr.name
    body = text[len(prefix):]
    parts = body.split(None, 3)
    if not parts:
        return
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in ("news", "headlines", "headline"):
        _handle_news_command(reply_to, args)
    elif cmd == "sources":
        _handle_sources_command(reply_to, args)
    elif cmd == "newshelp":
        p = prefix
        for line in HELP_LINES:
            _send_to(reply_to, line.format(prefix=p, p=p))
    elif cmd == "newsjoin":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {prefix}newsjoin <#channel>")
            return
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available (spoofed-prefix mode).")
            return
        ch = args[0]
        _send_to(reply_to, f"Joined {ch}." if _bot.join(ch) else f"Could not join {ch}.")
    elif cmd == "newspart":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {prefix}newspart <#channel>")
            return
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available (spoofed-prefix mode).")
            return
        ch = args[0]
        _send_to(reply_to, f"Left {ch}." if _bot.part(ch, "Leaving") else f"Not in {ch}.")


# ---------------------------------------------------------------------------
# Hook: privmsg_user — respond to !news in PM
# ---------------------------------------------------------------------------

@ophion.hook("privmsg_user")
def on_privmsg_user(data):
    text = data.text or ""
    prefix = CONF["command_prefix"]
    if not text.startswith(prefix):
        return

    target_p = data.target_p
    source_p = data.source_p
    if target_p is None or source_p is None:
        return
    # Only respond if message was sent to our pseudo-client nick
    if target_p.name.lower() != CONF["service_nick"].lower():
        return
    # Ignore messages from the pseudo-client itself to avoid loops
    if _bot is not None and target_p.name.lower() == source_p.name.lower():
        return

    reply_to = source_p.name
    body = text[len(prefix):]
    parts = body.split(None, 3)
    if not parts:
        return
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in ("news", "headlines", "headline"):
        _handle_news_command(reply_to, args)
    elif cmd == "sources":
        _handle_sources_command(reply_to, args)
    elif cmd == "newshelp":
        p = prefix
        for line in HELP_LINES:
            _send_to(reply_to, line.format(prefix=p, p=p))
    elif cmd == "newsjoin":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {prefix}newsjoin <#channel>")
            return
        ch = args[0]
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available (spoofed-prefix mode).")
            return
        if _bot.join(ch):
            _send_to(reply_to, f"Joined {ch}.")
        else:
            _send_to(reply_to, f"Could not join {ch}.")
    elif cmd == "newspart":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {prefix}newspart <#channel>")
            return
        ch = args[0]
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available (spoofed-prefix mode).")
            return
        if _bot.part(ch, "Leaving"):
            _send_to(reply_to, f"Left {ch}.")
        else:
            _send_to(reply_to, f"Not in {ch}.")
    elif cmd == "newsoper":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        p = prefix
        nick = CONF["service_nick"]
        for line in OPER_HELP_LINES:
            _send_to(reply_to, line.format(prefix=p, p=p, nick=nick))


# ---------------------------------------------------------------------------
# Timer: auto-post headlines on a schedule
# ---------------------------------------------------------------------------

def _auto_post():
    interval = CONF.get("auto_post_interval", 0)
    if not interval:
        return
    channels_list = CONF.get("auto_post_channels", [])
    topic = CONF.get("auto_post_topic", "world")
    keys = _resolve_keys(topic, None, None)
    headlines = _get_headlines(keys, CONF["max_headlines"])
    if not headlines:
        return
    for ch_name in channels_list:
        _send_to(ch_name, f"[Auto-news/{topic}] {headlines[0]}")
        for h in headlines[1:]:
            _send_to(ch_name, f"  {h}")


# ---------------------------------------------------------------------------
# Module lifecycle
# ---------------------------------------------------------------------------

def _introduce_bot() -> None:
    """Introduce the NewsBot pseudo-client.  Called from modinit() and, if the
    server is not yet fully initialised at load time, from a one-shot timer."""
    global _bot
    if _bot is not None:
        return  # already introduced
    try:
        _bot = ophion.make_pseudo_client(
            nick     = CONF["service_nick"],
            user     = CONF["service_user"],
            host     = CONF["service_host"],
            realname = CONF["service_realname"],
        )
        if _bot:
            ophion.log(f"m_news: introduced pseudo-client {_bot.name} (+Si, service-protected)")
            for ch in CONF.get("service_channels", []):
                _bot.join(ch)
        else:
            ophion.log(f"m_news: warning — nick {CONF['service_nick']!r} already in use, "
                       "using spoofed prefix instead")
    except AttributeError:
        _bot = None
        ophion.log("m_news: ophion.make_pseudo_client not available — using spoofed prefix")


def modinit():
    global _bot
    ophion.log("m_news: loaded — starting background feed prefetch")

    # Introduce the NewsBot pseudo-client (umode +S, no real socket).
    # load_all_modules() runs before make_server(&me) in ircd.c, so
    # make_pseudo_client() returns None on initial load.  If that happens,
    # schedule a one-shot timer to retry once the server is ready.
    _introduce_bot()
    if _bot is None:
        ophion.schedule_once("news_introduce_bot", _introduce_bot, 3)

    # Kick off initial background fetch so first !news is fast
    _refresh_all()

    # Register auto-post timer if configured
    interval = CONF.get("auto_post_interval", 0)
    if interval > 0:
        ophion.schedule("news_autopost", _auto_post, interval)

    # Refresh cache every cache_ttl seconds
    ttl = max(60, CONF.get("cache_ttl", 300))
    ophion.schedule("news_refresh", _refresh_all, ttl)
    return True


def moddeinit():
    global _bot
    ophion.cancel_timer("news_introduce_bot")
    ophion.cancel_timer("news_autopost")
    ophion.cancel_timer("news_refresh")
    if _bot is not None:
        _bot.exit("News module unloaded")
        _bot = None
    ophion.log("m_news: unloaded")
