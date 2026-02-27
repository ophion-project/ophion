# libop

libop is the runtime support library for the Ophion IRC server.  It
provides portable I/O multiplexing, TLS, memory management, data
structures, and network utilities used throughout the server.

libop originated as a fork of libratbox (the support library in
ircd-ratbox/charybdis), but has since diverged so significantly that it
is no longer compatible with or a drop-in replacement for libratbox.

## Notable changes from libratbox

- **I/O backends** — epoll, kqueue, /dev/poll, SIGIO, select, poll, and
  io\_uring (Linux 5.1+) backends; the active backend is selected at
  startup and can be forced via `LIBOP_USE_IOTYPE`.
- **sendbuf** — a dedicated send-buffer layer (`op_sendbuf_*`) separate
  from the receive linebuf, allowing vectored writes and zero-copy paths.
- **linebuf** — the `op_linebuf_*` API handles arbitrary-length IRC lines;
  the old 512-byte hard limit is no longer enforced at this layer.
- **op\_radixtree** — radix-tree dictionary replacing the older
  `irc_radixtree`; used for nick/channel hash tables and configuration
  lookups throughout the server.
- **op\_dictionary** — skip-list ordered dictionary for sorted iteration.
- **Block allocator** — `op_bh_*` slab/block-heap allocator for
  high-churn objects (clients, channels, ban entries).
- **arc4random** — cryptographically-strong PRNG with automatic reseeding.
- **Removed: patricia trie** — `op_patricia` has been removed.  IP-address
  lookups that formerly used the patricia trie now use open-addressing
  hash tables embedded in the ircd (see `ircd/reject.c` and
  `ircd/s_conf.c`).  String-keyed lookups use `op_radixtree` or
  `op_dictionary`.

## Thread safety

Most of this library is **not thread-safe**.  Do not use it from multiple
threads without external locking.

## Linebuf notes

The linebuf layer buffers incoming and outgoing data in line-granular
chunks to simplify IRC protocol handling.  A terminated linebuf always
ends with CR/LF (and a NUL when read back via `op_linebuf_get`).
`linebuf->overflow` is set if incoming data exceeds the configured
per-line limit and the excess was discarded.

## Helper processes

The helper API (`op_helper_*`) spawns and manages child processes that
communicate with the parent over a socket pair.  Used by the TLS helper
(`ssld`) and the WebSocket upgrade daemon (`wsockd`).

The DNS resolver is **not** a helper process — it runs entirely in-process
inside the ircd (`ircd/res.c`) using a single UDP socket registered with the
libop event loop via `op_socket` / `op_setselect` / `op_event_add`.
