"""
python_modules/m_news.py — in-process news bot module for Ophion.

Runs inside the ircd process (no external daemon or IRC connection required).
Fetches RSS/Atom headlines in background threads, caches them, and delivers
them to channels in response to commands or on an auto-post timer.

Load with:   /modload m_news.py
Unload with: /modunload m_news.py

User commands (channel or PM to NewsBot)
-----------------------------------------
  !news [topic|source|leaning ...]
      Fetch headlines.  Mix and match any of:
        topic   : world, us, uk, politics, tech, science, business,
                  finance, sports, health, environment, entertainment
        leaning : left, center-left, center, center-right, right
        source  : ap  reuters  bbc  aljazeera  guardian  nyt
                  npr  politico  hill  fox
                  ars  verge  wired  techcrunch  sciam
                  wsj  cnbc  espn  cbssports
                  (or any key shown by !sources)
      Examples: !news   !news tech   !news bbc   !news world center-left

  !sources [filter]
      List available source keys.  Optional filter by topic or leaning.

  !newshelp
      Show this usage summary.

Oper-only commands (IRC oper, channel or PM to NewsBot)
---------------------------------------------------------
  !newsjoin <#channel>    Have NewsBot join a channel.
  !newspart <#channel>    Have NewsBot leave a channel.
  !newsoper               Show oper command list (PM only).

Configuration — edit CONF below
---------------------------------
"""

from __future__ import annotations

import html
import json
import os
import queue
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

import ophion

# ---------------------------------------------------------------------------
# External config file
#
# When installed, this module lives at:
#   <prefix>/modules/python/m_news.py
# and the config file is expected at:
#   <prefix>/etc/news.conf   (JSON, created by setup.py)
#
# The path is derived from __file__ at import time so it works regardless
# of the installation prefix.  If the file doesn't exist the built-in
# CONF defaults below are used as-is.
# ---------------------------------------------------------------------------
_CONF_FILE: str = os.path.join(
    os.path.dirname(                        # <prefix>
        os.path.dirname(                    # <prefix>/modules
            os.path.dirname(               # <prefix>/modules/python
                os.path.abspath(__file__)
            )
        )
    ),
    "etc", "news.conf"
)

description = "In-process news bot — delivers RSS/Atom headlines to channels"
version     = "1.4"

CONF: dict = {
    # --- pseudo-client identity -------------------------------------------
    "service_nick":       "NewsBot",          # IRC nick shown in channels
    "service_user":       "newsbot",          # username / ident
    "service_host":       "services.local",   # displayed hostname
    "service_realname":   "Ophion News Service",
    "service_channels":   [],                 # channels to auto-join on load

    # --- command interface -------------------------------------------------
    "command_prefix":     "!",                # trigger character(s)
    "max_headlines":      5,                  # headlines returned per query

    # --- auto-posting (0 = disabled) --------------------------------------
    "auto_post_interval": 0,                  # seconds between auto-posts
    "auto_post_channels": [],                 # e.g. ["#news", "#lobby"]
    "auto_post_topic":    "world",            # topic used for auto-posts

    # --- feed fetching ----------------------------------------------------
    "cache_ttl":          300,                # seconds before re-fetching
    "fetch_timeout":      15,                 # curl timeout in seconds
}

# ---------------------------------------------------------------------------
# News sources
# (name, feed_url, leaning, topics)
# ---------------------------------------------------------------------------

SOURCES: Dict[str, Tuple[str, str, str, List[str]]] = {
    # --- General / world news ------------------------------------------------
    "ap":        ("AP News",            "https://feeds.apnews.com/rss/apf-topnews",
                  "center",            ["world", "us", "politics"]),
    "reuters":   ("Reuters",            "https://feeds.reuters.com/reuters/topNews",
                  "center",            ["world", "business"]),
    "bbc":       ("BBC World",          "https://feeds.bbci.co.uk/news/rss.xml",
                  "center",            ["world", "uk"]),
    "aljazeera": ("Al Jazeera",         "https://www.aljazeera.com/xml/rss/all.xml",
                  "center",            ["world", "politics"]),
    "guardian":  ("The Guardian",       "https://www.theguardian.com/world/rss",
                  "center-left",       ["world", "us", "politics", "environment"]),
    "nyt":       ("NY Times",           "https://rss.nytimes.com/services/xml/rss/nyt/HomePage.xml",
                  "center-left",       ["world", "us", "politics"]),
    # --- US / politics -------------------------------------------------------
    "npr":       ("NPR",                "https://feeds.npr.org/1001/rss.xml",
                  "center-left",       ["us", "world"]),
    "politico":  ("Politico",           "https://www.politico.com/rss/politicopicks.xml",
                  "center",            ["politics", "us"]),
    "hill":      ("The Hill",           "https://thehill.com/rss/syndicator/19110",
                  "center",            ["politics", "us"]),
    "fox":       ("Fox News",           "https://moxie.foxnews.com/google-publisher/latest.xml",
                  "right",             ["world", "us", "politics"]),
    # --- Technology / science ------------------------------------------------
    "ars":       ("Ars Technica",       "https://feeds.arstechnica.com/arstechnica/index",
                  "center",            ["tech", "science"]),
    "verge":     ("The Verge",          "https://www.theverge.com/rss/index.xml",
                  "center-left",       ["tech", "science", "entertainment"]),
    "wired":     ("Wired",              "https://www.wired.com/feed/rss",
                  "center-left",       ["tech", "science"]),
    "techcrunch":("TechCrunch",         "https://techcrunch.com/feed/",
                  "center-left",       ["tech", "business"]),
    "sciam":     ("Scientific American","https://www.scientificamerican.com/platform/syndication/rss/",
                  "center",            ["science", "health"]),
    # --- Business / finance --------------------------------------------------
    "wsj":       ("Wall Street Journal","https://feeds.a.dj.com/rss/RSSWorldNews.xml",
                  "center-right",      ["world", "business", "finance"]),
    "cnbc":      ("CNBC",               "https://www.cnbc.com/id/100003114/device/rss/rss.html",
                  "center",            ["business", "finance"]),
    # --- Sports --------------------------------------------------------------
    "espn":      ("ESPN",               "https://www.espn.com/espn/rss/news",
                  "center",            ["sports"]),
    "cbssports": ("CBS Sports",         "https://www.cbssports.com/rss/headlines/",
                  "center",            ["sports"]),
}

_LEANINGS = {"left", "center-left", "center", "center-right", "right"}

# ---------------------------------------------------------------------------
# IRC output safety
# ---------------------------------------------------------------------------

# Control characters that must never appear in IRC PRIVMSG text.
# We keep \x02 (bold), \x03 (colour), \x0f (reset), \x16 (reverse),
# \x1d (italic), \x1e (strikethrough), \x1f (underline) — these are the
# standard mIRC formatting codes intentionally used in HELP_LINES etc.
# Everything else in the C0 range is stripped.
_IRC_STRIP = re.compile(
    r'[\x00-\x01\x04-\x08\x0b\x0c\x0e\x11-\x12\x14-\x15\x17-\x1c\x7f]'
)

# Safe maximum length for message text.  IRC line limit is 512 bytes
# including the CRLF; a typical bot prefix + PRIVMSG target + " :" eats
# ~60–80 bytes.  400 chars leaves comfortable headroom even for long
# channel names and Unicode multi-byte sequences (since we count chars,
# not bytes, this is conservative).
_IRC_MAX_TEXT = 400

# Characters that must never appear anywhere inside a raw IRC line.
# CR and LF terminate the line; NUL terminates C strings in many servers.
_IRC_LINE_UNSAFE = re.compile(r'[\x00\r\n]')


def _irc_safe(text: str, max_len: int = _IRC_MAX_TEXT) -> str:
    """Strip dangerous control characters and truncate to a safe length.

    Preserves intentional IRC formatting codes (bold, colour, reset, etc.)
    while removing NUL bytes, BEL, raw DEL, and other non-display C0
    characters that could trigger unexpected client behaviour.
    """
    text = _IRC_STRIP.sub('', text)
    if len(text) > max_len:
        text = text[:max_len - 1] + '\u2026'   # … (ellipsis)
    return text

# ---------------------------------------------------------------------------
# Thread-safe logging bridge
#
# ophion.log() calls into the C extension (ilog()), which accesses a FILE*
# without a lock.  Calling it from background fetch threads would race with
# the main thread.  Instead, background threads push messages onto
# _log_queue (a lock-free SimpleQueue); the main thread drains the queue
# at the start of _get_items() and in hook handlers — both of which run
# exclusively on the main ircd event-loop thread.
# ---------------------------------------------------------------------------

_log_queue: queue.SimpleQueue = queue.SimpleQueue()


def _flush_log() -> None:
    """Drain _log_queue and emit each message via ophion.log().

    Must only be called from the main (ircd event-loop) thread.
    """
    while True:
        try:
            msg = _log_queue.get_nowait()
        except queue.Empty:
            break
        ophion.log(msg)

# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

# source_key → {"items": [(title, link), ...], "fetched_at": float}
_cache: Dict[str, dict] = {}
_bot = None                     # ophion.PseudoClient (set in modinit)
_cache_lock = threading.Lock()
_in_flight: set = set()         # keys currently being fetched (guarded by _cache_lock)
_CACHE_MAX = 256                # hard cap: refuse new entries beyond this size

# ---------------------------------------------------------------------------
# RSS / Atom parser helpers
# ---------------------------------------------------------------------------


def _strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    return html.unescape(text).strip()


def _parse_feed(xml_bytes: bytes) -> List[Tuple[str, str]]:
    """Return a list of (title, link) pairs from raw RSS/Atom XML bytes."""
    items: List[Tuple[str, str]] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return items

    # RSS 2.0 — <item><title> + <link>
    for item in root.iter("item"):
        t = _strip_html(item.findtext("title") or "")
        link = (item.findtext("link") or "").strip()
        if t:
            items.append((t, link))

    # Atom — <entry><title> + <link href="…">
    if not items:
        for entry in root.iter("{http://www.w3.org/2005/Atom}entry"):
            t = _strip_html(
                entry.findtext("{http://www.w3.org/2005/Atom}title") or ""
            )
            link_el = entry.find("{http://www.w3.org/2005/Atom}link")
            link = (link_el.get("href", "") if link_el is not None else "").strip()
            if t:
                items.append((t, link))

    return items


def _fetch_source(key: str) -> List[Tuple[str, str]]:
    """Fetch and parse one source.

    Uses curl via subprocess to avoid SSL library conflicts between the ircd
    binary (wolfSSL) and Python's ssl module (OpenSSL).

    Raises RuntimeError on failure.  Does NOT call ophion.log() — this
    function may run in a background thread.  The caller is responsible for
    logging any exception.
    """
    _name, url, _leaning, _topics = SOURCES[key]
    timeout = CONF["fetch_timeout"]
    result = subprocess.run(
        [
            "curl", "-fsSL",
            "--connect-timeout", "10",
            "--max-time", str(timeout),
            "-A", "Ophion-NewsBot/1.0",
            "--max-filesize", "524288",   # 512 KB cap
            url,
        ],
        capture_output=True,
        timeout=timeout + 15,
    )
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace").strip()[:200]
        raise RuntimeError(f"curl exit {result.returncode}: {stderr}")
    return _parse_feed(result.stdout)


def _normalize_title(title: str) -> str:
    """Return a canonical form of *title* used for deduplication.

    Strips trailing punctuation, collapses whitespace, and lowercases so that
    near-identical headlines from different wire services don't both appear.
    """
    t = re.sub(r"\s+", " ", title).strip().lower()
    return t.rstrip(".,!?:;")


def _get_items(keys: List[str], limit: int) -> List[Tuple[str, str, str]]:
    """Return up to *limit* (title, link, source_key) tuples across *keys*.

    Stale cache entries are refreshed in background threads.  Returns whatever
    is currently cached — may be empty on the very first call.

    Results are interleaved round-robin across sources so that the output
    contains variety rather than N headlines from whichever source sorts first.
    Deduplication is case-insensitive and ignores trailing punctuation.
    """
    # Drain any log messages queued by background fetch threads before we
    # do anything else — we are guaranteed to be on the main thread here.
    _flush_log()

    now = time.monotonic()
    ttl = CONF["cache_ttl"]

    with _cache_lock:
        to_refresh = [
            k for k in keys
            if (e := _cache.get(k)) is None or now - e["fetched_at"] > ttl
        ]

    for key in to_refresh:
        _refresh_key(key)

    # Build per-source queues (preserves feed order within each source).
    with _cache_lock:
        queues: List[List[Tuple[str, str, str]]] = [
            [(t, l, k) for t, l in (_cache[k]["items"] if _cache.get(k) else [])]
            for k in keys
        ]

    # Round-robin across queues, deduplicating by normalised title.
    seen: set = set()
    unique: List[Tuple[str, str, str]] = []
    queues = [q for q in queues if q]
    while len(unique) < limit and queues:
        next_queues = []
        for q in queues:
            if len(unique) >= limit:
                break
            title, link, key = q.pop(0)
            norm = _normalize_title(title)
            if norm not in seen:
                seen.add(norm)
                unique.append((title, link, key))
            if q:
                next_queues.append(q)
        queues = next_queues

    return unique


def _refresh_key(key: str) -> None:
    """Fetch *key* in a background thread and update the cache.

    No-ops if a fetch for *key* is already in progress, preventing thread
    pile-up when the network is slow or unreachable.
    """
    with _cache_lock:
        if key in _in_flight:
            return
        _in_flight.add(key)

    def _worker():
        # NOTE: do NOT call ophion.log() here — this runs in a background
        # thread and ophion.log() calls ilog() via the C extension, which
        # accesses a FILE* without a lock.  Push messages to _log_queue
        # instead; the main thread drains it in _get_items()/_flush_log().
        try:
            items = _fetch_source(key)
            with _cache_lock:
                if key in _cache:
                    # Key already exists — update in place regardless of cap.
                    if items:
                        _cache[key] = {"items": items, "fetched_at": time.monotonic()}
                    else:
                        # Fetch returned empty (feed is up but has no items) —
                        # keep existing headlines, bump timestamp to avoid a
                        # rapid retry storm while the feed is temporarily empty.
                        _cache[key]["fetched_at"] = time.monotonic()
                elif len(_cache) < _CACHE_MAX:
                    # New key — only insert if below the hard size cap.
                    _cache[key] = {"items": items or [], "fetched_at": time.monotonic()}
        except Exception as exc:
            # Queue the error for the main thread to log via ophion.log().
            _log_queue.put(f"m_news: fetch {key}: {exc}")
            # Even on error, bump the timestamp so we don't hammer the feed.
            with _cache_lock:
                if key in _cache:
                    _cache[key]["fetched_at"] = time.monotonic()
        finally:
            with _cache_lock:
                _in_flight.discard(key)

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

    if topic or leaning:
        keys = [
            k for k, (_, _, src_lean, src_topics) in SOURCES.items()
            if (not topic or topic in src_topics) and
               (not leaning or leaning == src_lean or
                (leaning == "left"  and src_lean in ("left", "center-left")) or
                (leaning == "right" and src_lean in ("right", "center-right")))
        ]
        return keys or list(SOURCES.keys())

    # Default: world-topic sources
    return [k for k, (_, _, _, topics) in SOURCES.items() if "world" in topics][:8]


# ---------------------------------------------------------------------------
# Sending helpers
# ---------------------------------------------------------------------------


def _send_to(target_name: str, text: str) -> None:
    """Send a PRIVMSG from the NewsBot pseudo-client to a channel or user.

    Applies IRC safety filtering to *text* before sending.
    """
    text = _irc_safe(text)
    if _bot is not None:
        _bot.privmsg(target_name, text)
        return
    # Fallback: spoof the prefix (if pseudo-client creation failed).
    #
    # We build a raw IRC line here, so both the target and the prefix
    # components must not contain CR, LF, or NUL — any of those would
    # terminate the line early and inject arbitrary protocol bytes.
    # Strip them defensively; a legitimate channel name or nick never
    # contains these characters anyway.
    safe_target = _IRC_LINE_UNSAFE.sub('', target_name)
    safe_nick   = _IRC_LINE_UNSAFE.sub('', CONF['service_nick'])
    safe_user   = _IRC_LINE_UNSAFE.sub('', CONF['service_user'])
    safe_host   = _IRC_LINE_UNSAFE.sub('', ophion.me.name)
    if not safe_target:
        return
    prefix = f"{safe_nick}!{safe_user}@{safe_host}"
    ch = ophion.find_channel(safe_target)
    if ch:
        ch.send(f":{prefix} PRIVMSG {safe_target} :{text}")
    else:
        client = ophion.find_named_client(safe_target)
        if client:
            client.send(f":{prefix} PRIVMSG {safe_target} :{text}")


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

HELP_LINES = [
    "\x02NewsBot\x02 — fetches live headlines from RSS feeds",
    "  \x02{p}news\x02 [N] [topic] [leaning] [source]  — fetch headlines (N = count, 1-15)",
    "  \x02{p}sources\x02 [filter]                      — list sources with cache status",
    "  \x02{p}newshelp\x02                               — this message",
    "Topics   : world us uk politics tech science business finance sports health environment entertainment",
    "Leanings : left center-left center center-right right",
    "Sources  : " + "  ".join(sorted(SOURCES)),
    "Examples : {p}news tech   {p}news 3 bbc   {p}news world center-left   {p}news 10 fox",
]

OPER_HELP_LINES = [
    "\x02NewsBot oper commands\x02 (IRC oper required):",
    "  \x02{p}newsjoin\x02 <#channel>       — have NewsBot join a channel",
    "  \x02{p}newspart\x02 <#channel>       — have NewsBot leave a channel",
    "  \x02{p}newsstatus\x02                — show cache status for all sources",
    "  \x02{p}refresh\x02 [source]          — force refresh one or all sources",
]


def _handle_news_command(reply_to: str, args: List[str]) -> None:
    topic = leaning = source = None
    limit = CONF["max_headlines"]
    for a in args:
        a_low = a.lower()
        if a_low.isdigit() and 1 <= int(a_low) <= 15:
            limit = int(a_low)
        elif a_low in _LEANINGS:
            leaning = a_low
        elif a_low in SOURCES:
            source = a_low
        elif re.match(r'^[a-z]{2,20}$', a_low):
            # Only accept plausible topic words; ignore garbage tokens silently.
            topic = a_low

    # Warn when the requested source doesn't cover the requested topic so the
    # user knows the topic filter was ignored rather than silently dropping it.
    if source and topic:
        src_topics = SOURCES[source][3]
        if topic not in src_topics:
            _send_to(reply_to,
                     f"\x02Note:\x02 {SOURCES[source][0]} covers "
                     f"{', '.join(src_topics)}, not \x02{topic}\x02 "
                     f"— showing all {SOURCES[source][0]} headlines.")

    keys  = _resolve_keys(topic, leaning, source)
    items = _get_items(keys, limit)

    if not items:
        _send_to(reply_to,
                 "No headlines cached yet — fetching now, try again in a moment.")
        return

    label = source or topic or "world"
    _send_to(reply_to, f"\x02Top {len(items)} headlines\x02 [{label}]:")
    for i, (title, link, key) in enumerate(items, 1):
        src_name = SOURCES[key][0]
        line = f"  {i}. \x02[{src_name}]\x02 {title}"
        if link:
            line += f" — {link}"
        _send_to(reply_to, line)


def _handle_sources_command(reply_to: str, args: List[str]) -> None:
    filt = args[0].lower() if args else None
    # Validate filter: only accept known topics, leanings, or source keys.
    if filt and not (filt in SOURCES or filt in _LEANINGS or
                     any(filt in topics
                         for _, _, _, topics in SOURCES.values())):
        _send_to(reply_to, f"Unknown filter \x02{filt}\x02 — try a topic, leaning, or source key.")
        return
    matching = [
        (k, name, lean, topics)
        for k, (name, _, lean, topics) in sorted(SOURCES.items())
        if not filt or filt in topics or filt == lean or filt in lean
    ]
    if not matching:
        _send_to(reply_to, f"No sources match \x02{filt}\x02.")
        return
    header = f"\x02{len(matching)} source(s)\x02"
    if filt:
        header += f" matching \x02{filt}\x02"
    _send_to(reply_to, header + ":")
    now = time.monotonic()
    ttl = CONF["cache_ttl"]
    with _cache_lock:
        snap = {k: (len(v["items"]), now - v["fetched_at"]) for k, v in _cache.items()}
    for k, name, lean, topics in matching[:20]:
        if k in snap:
            count, age = snap[k]
            status = f"[{count} items, {'stale' if age > ttl else f'{int(age)}s old'}]"
        else:
            status = "[not cached]"
        _send_to(reply_to,
                 f"  \x02{k}\x02 — {name} [{lean}] topics: {', '.join(topics)}  {status}")


def _dispatch_command(reply_to: str, source_p, cmd: str,
                      args: List[str], is_channel: bool) -> None:
    """Central command dispatcher shared by channel and PM handlers."""
    # Drain any pending log messages from background threads before handling
    # commands — we are guaranteed to be on the main ircd event-loop thread.
    _flush_log()

    p = CONF["command_prefix"]

    if cmd in ("news", "headlines", "headline"):
        _handle_news_command(reply_to, args)

    elif cmd == "sources":
        _handle_sources_command(reply_to, args)

    elif cmd == "newshelp":
        for line in HELP_LINES:
            _send_to(reply_to, line.format(p=p, prefix=p))

    elif cmd == "newsjoin":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {p}newsjoin <#channel>")
            return
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available.")
            return
        ch = args[0]
        _send_to(reply_to,
                 f"Joined {ch}." if _bot.join(ch) else f"Could not join {ch}.")

    elif cmd == "newspart":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if not args or not args[0].startswith(("#", "&")):
            _send_to(reply_to, f"Usage: {p}newspart <#channel>")
            return
        if _bot is None:
            _send_to(reply_to, "No pseudo-client available.")
            return
        ch = args[0]
        _send_to(reply_to,
                 f"Left {ch}." if _bot.part(ch, "Leaving") else f"Not in {ch}.")

    elif cmd == "newsstatus":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        now = time.monotonic()
        ttl = CONF["cache_ttl"]
        with _cache_lock:
            snap = {k: (len(v["items"]), now - v["fetched_at"]) for k, v in _cache.items()}
        _send_to(reply_to, f"\x02NewsBot cache\x02 — {len(SOURCES)} sources, TTL {ttl}s:")
        for key in sorted(SOURCES):
            name = SOURCES[key][0]
            if key not in snap:
                _send_to(reply_to, f"  \x02{key}\x02 ({name}): never fetched")
            else:
                count, age = snap[key]
                flag = "STALE" if age > ttl else "ok"
                _send_to(reply_to,
                         f"  \x02{key}\x02 ({name}): {count} items, {int(age)}s ago [{flag}]")

    elif cmd == "refresh":
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        if args and args[0].lower() in SOURCES:
            key = args[0].lower()
            _refresh_key(key)
            _send_to(reply_to, f"Refreshing \x02{SOURCES[key][0]}\x02 in background.")
        else:
            _refresh_all()
            _send_to(reply_to, f"Refreshing all \x02{len(SOURCES)}\x02 sources in background.")

    elif cmd == "newsoper" and not is_channel:
        if not source_p.is_oper:
            _send_to(reply_to, "Permission denied — IRC operator required.")
            return
        nick = CONF["service_nick"]
        for line in OPER_HELP_LINES:
            _send_to(reply_to, line.format(p=p, prefix=p, nick=nick))


# ---------------------------------------------------------------------------
# Hook: channel_join — auto-voice NewsBot when it joins any channel
# ---------------------------------------------------------------------------

@ophion.hook("channel_join")
def on_channel_join(data):
    client  = data.client
    channel = data.chptr
    if client is None or channel is None:
        return
    if _bot is not None and client.name == _bot.name:
        _bot.voice_in(channel.name)


# ---------------------------------------------------------------------------
# Hook: privmsg_channel — respond to !commands in channel
# ---------------------------------------------------------------------------

@ophion.hook("privmsg_channel")
def on_privmsg_channel(data):
    text = data.text or ""
    p = CONF["command_prefix"]
    if not text.startswith(p):
        return

    chptr    = data.chptr
    source_p = data.source_p
    if chptr is None or source_p is None:
        return

    # Only respond in channels the bot has actually joined.
    if _bot is None or not _bot.is_in_channel(chptr.name):
        return

    body  = text[len(p):]
    parts = body.split(None, 3)
    if not parts:
        return

    _dispatch_command(
        reply_to   = chptr.name,
        source_p   = source_p,
        cmd        = parts[0].lower(),
        args       = parts[1:],
        is_channel = True,
    )


# ---------------------------------------------------------------------------
# Hook: privmsg_user — respond to !commands sent directly to NewsBot
# ---------------------------------------------------------------------------

@ophion.hook("privmsg_user")
def on_privmsg_user(data):
    text = data.text or ""
    p = CONF["command_prefix"]
    if not text.startswith(p):
        return

    target_p = data.target_p
    source_p = data.source_p
    if target_p is None or source_p is None:
        return
    if target_p.name.lower() != CONF["service_nick"].lower():
        return
    if _bot is not None and source_p.name.lower() == _bot.name.lower():
        return   # ignore echoes from ourselves

    body  = text[len(p):]
    parts = body.split(None, 3)
    if not parts:
        return

    _dispatch_command(
        reply_to   = source_p.name,
        source_p   = source_p,
        cmd        = parts[0].lower(),
        args       = parts[1:],
        is_channel = False,
    )


# ---------------------------------------------------------------------------
# Timer: auto-post headlines on a schedule
# ---------------------------------------------------------------------------

def _auto_post():
    _flush_log()
    interval = CONF.get("auto_post_interval", 0)
    if not interval:
        return
    channels_list = CONF.get("auto_post_channels", [])
    topic = CONF.get("auto_post_topic", "world")
    keys  = _resolve_keys(topic, None, None)
    items = _get_items(keys, CONF["max_headlines"])
    if not items:
        return
    for ch_name in channels_list:
        _send_to(ch_name, f"\x02Auto-news\x02 [{topic}] — {len(items)} headline(s):")
        for i, (title, link, key) in enumerate(items, 1):
            src_name = SOURCES[key][0]
            line = f"  {i}. \x02[{src_name}]\x02 {title}"
            if link:
                line += f" — {link}"
            _send_to(ch_name, line)


# ---------------------------------------------------------------------------
# Module lifecycle
# ---------------------------------------------------------------------------

def _introduce_bot() -> None:
    """Introduce the NewsBot pseudo-client.

    Called from modinit() and, if the server is not yet fully initialised
    at load time, retried via a one-shot timer.
    """
    global _bot
    if _bot is not None:
        return
    try:
        _bot = ophion.make_pseudo_client(
            nick     = CONF["service_nick"],
            user     = CONF["service_user"],
            host     = CONF["service_host"],
            realname = CONF["service_realname"],
        )
        if _bot:
            ophion.log(
                f"m_news: introduced pseudo-client {_bot.name} (+Si, service-protected)")
            for ch in CONF.get("service_channels", []):
                _bot.join(ch)  # channel_join hook will auto-voice
        else:
            ophion.log(
                f"m_news: warning — nick {CONF['service_nick']!r} already in use, "
                "using spoofed prefix instead")
    except AttributeError:
        _bot = None
        ophion.log("m_news: ophion.make_pseudo_client not available — using spoofed prefix")


def _load_conf_file():
    """Load news.conf from etc/ and update CONF with any values found."""
    if not os.path.isfile(_CONF_FILE):
        return
    try:
        with open(_CONF_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        for key, value in data.items():
            if key in CONF:
                CONF[key] = value
        ophion.log(f"m_news: loaded config from {_CONF_FILE}")
    except Exception as exc:
        ophion.log(f"m_news: warning — could not read {_CONF_FILE}: {exc}")


def modinit():
    _load_conf_file()
    ophion.log("m_news: loaded — starting background feed prefetch")

    # Introduce the NewsBot pseudo-client.
    # load_all_modules() runs before make_server(&me) in ircd.c, so
    # make_pseudo_client() may return None; retry after 3 s if so.
    _introduce_bot()
    if _bot is None:
        ophion.schedule_once("news_introduce_bot", _introduce_bot, 3)

    _refresh_all()

    interval = CONF.get("auto_post_interval", 0)
    if interval > 0:
        ophion.schedule("news_autopost", _auto_post, interval)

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
    # Drain any remaining log messages queued by background threads so that
    # they appear in the ircd log before the module is torn down.
    _flush_log()
    ophion.log("m_news: unloaded")
