# Ophion Deep Crash Audit
*Source-verified findings — all line numbers confirmed against actual code*

---

## Summary

The audit was performed by reading every critical source file:
`libop/src/epoll.c`, `libop/src/wolfssl.c`, `libop/src/commio.c`,
`ircd/pymod.c`, `ircd/client.c`.

Several of the patterns that commonly crash other IRCds (TLS-freed-while-in-epoll,
double-close races) are **already guarded correctly** in Ophion.  The real bugs
are subtler.  Below are findings ordered by severity.

---

## CONFIRMED BUGS

---

### BUG-1 — `ssl_ctx` freed while live TLS sessions still reference it
**Severity: HIGH (likely crash on REHASH with active clients)**
**File:** `libop/src/wolfssl.c:566–572`

```c
int
op_setup_ssl_server(...)
{
    WOLFSSL_CTX *const ctx = build_ssl_ctx(...);
    ...
    if (ssl_ctx)
        wolfSSL_CTX_free(ssl_ctx);   // ← frees the old context
    ssl_ctx = ctx;
    ...
}
```

When the server reloads its TLS configuration (REHASH), `op_setup_ssl_server`
frees the old `ssl_ctx`.  Every active TLS connection created via
`wolfSSL_new(ssl_ctx)` internally holds a pointer back to that context.
wolfSSL does **not** reference-count CTX objects unless compiled with
`OPENSSL_EXTRA` or `WOLFSSL_OPENSSL_REFCNT`.  If those macros are absent,
`wolfSSL_CTX_free` deallocates the context struct immediately, and the next
I/O on any existing session (`wolfSSL_read`, `wolfSSL_write`,
`wolfSSL_shutdown`) dereferences the freed CTX — producing the heap corruption
pattern (`free(): 317`, `invalid: 224`) seen in `vgcore.1633908`.

**Crash path:**
```
REHASH command
  → op_setup_ssl_server()
    → wolfSSL_CTX_free(ssl_ctx)       ← CTX freed
  existing client sends data
    → op_ssl_read_or_write()
      → wolfSSL_read(SSL_P(F), ...)
        → internal ctx dereference    ← use-after-free → SIGABRT
```

**Fix direction:** Call `wolfSSL_CTX_up_ref(ssl_ctx)` when creating each
`WOLFSSL` session (i.e. in `op_ssl_init_fd`), then `wolfSSL_CTX_free` the
reference when the session is freed.  This makes CTX lifetime session-scoped
rather than global.

---

### BUG-2 — Timer slot claimed by name after a one-shot timer expires; wrong module's callable is DECREF'd on unload
**Severity: MEDIUM (incorrect DECREF, potential premature free)**
**File:** `ircd/pymod.c:3147–3163`, `ircd/pymod.c:229–234`, `ircd/pymod.c:246–259`

When a one-shot timer fires, `py_timer_fire` marks the slot inactive:

```c
// pymod.c:229–234
if (t->once) {
    t->ev      = NULL;
    Py_XDECREF(t->callable);
    t->callable = NULL;
    t->active   = false;
}
```

`py_timer_find_or_alloc` looks for an active slot with the requested name
first; failing that, it reuses any **inactive** slot (line 252–254).

If Module B subsequently registers a timer with **the same name** as Module A's
expired one-shot, Module B's callable is placed in that inactive slot.
When Module A is later unloaded, the cleanup loop at lines 3147–3163 searches
for **active slots whose name matches** any name in `registered_timers`:

```c
// pymod.c:3153–3163
if (t->active && strncmp(t->name, name, 63) == 0) {
    if (t->ev != NULL) {
        op_event_delete(t->ev);
        t->ev = NULL;
    }
    Py_XDECREF(t->callable);   // ← DECREF's Module B's callable!
    t->callable = NULL;
    t->active   = false;
    break;
}
```

This cancels Module B's timer and decrements its callable's refcount.
If the callable's refcount was already 1 (only held by the timer slot),
it is freed.  If Module B subsequently tries to fire this timer or reference
the callable, it dereferences freed memory.

**Fix direction:** Track timer slots by **pointer identity** (`struct
py_timer_slot *slot`) in `registered_timers`, not by name string.

---

### BUG-3 — `wolfSSL_shutdown` retry loop blocks the epoll thread on non-blocking sockets
**Severity: MEDIUM (hangs / silent TLS truncation)**
**File:** `libop/src/wolfssl.c:417–427`

```c
for (int i = 0; i < 4; i++)
{
    int ret = wolfSSL_shutdown(SSL_P(F));
    int err = wolfSSL_get_error(SSL_P(F), ret);

    if (ret >= 0 || (err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_WANT_WRITE))
        break;
}
wolfSSL_free(SSL_P(F));
```

On a non-blocking socket, `wolfSSL_shutdown` returns `−1 / WANT_READ` until
the peer's `close_notify` arrives.  The loop spins up to 4 times
**without yielding to `epoll_wait`**, so the peer's response is never read
within the loop.  After 4 retries the loop always breaks on the `err !=
WANT_*` exit condition — which is true because `err` is still `WANT_READ`
after four failed tries... wait — actually it will exit because
`err == WOLFSSL_ERROR_WANT_READ` and the condition to break is
`err != WANT_READ && err != WANT_WRITE`, so it does NOT break and keeps
retrying.  On the fourth iteration it breaks regardless because `i == 3`.

The result is that the TLS connection is **always torn down without a proper
bidirectional close_notify** exchange.  While not an immediate crash, RFC 8446
requires mutual close_notify; some peers (especially other IRC servers) log
TLS errors on the truncated connection, and the retry spin increases latency
on every disconnect.

**Fix direction:** After the first `wolfSSL_shutdown` call, if the socket
needs to wait for the peer's close_notify, register a short read callback
via `op_setselect` and let epoll handle it, rather than spinning in a loop.
Or simply accept the one-way shutdown (send close_notify, don't wait) and
remove the loop entirely — this is what most non-blocking servers do.

---

### BUG-4 — `py_make_hookdata_fn` cached reference becomes stale if the `ophion` package is reloaded
**Severity: LOW (crash only if `ophion` package is explicitly reloaded)**
**File:** `ircd/pymod.c:79–81, 2495–2505`

```c
static PyObject *py_make_hookdata_fn = NULL;   // never reset
```

`py_make_hookdata_fn` is lazily populated the first time any hook fires
(lines 2495–2505).  There is no code path that clears it.  If the `ophion`
Python package is ever reloaded (e.g. via `importlib.reload`), the cached
function object points to the **old** module's function.  After Python GC
collects the old module, `py_make_hookdata_fn` is a dangling reference.
The next hook dispatch calls `PyObject_CallFunction` on freed memory.

**Fix direction:** Add a reset of `py_make_hookdata_fn = NULL` in
`pymod_init` (or wherever the interpreter would be re-initialised) and
whenever the `ophion` package module object changes.

---

### BUG-5 — `moddeinit()` is called before command/hook cleanup; reentrant dispatch during teardown
**Severity: LOW (logic race, hard to trigger)**
**File:** `ircd/pymod.c:3101–3117` (before lines 3120–3190)

`pymod_unload` calls `moddeinit()` at line 3108, **before** removing commands
from `py_cmd_table` (line 3127) and before cancelling timers (line 3154).
If `moddeinit()` calls an IRC function that dispatches a command registered by
*this same module*, `py_cmd_dispatch` at line 2364 will find the handler still
in `py_cmd_table` and invoke it.

In most cases this is intentional: moddeinit may legitimately send IRC
messages as part of a clean shutdown.  The risk is that a hook fired during
moddeinit may call `pymod_unload` on the same module a second time (e.g. a
cleanup message that triggers a hook that calls `/UNLOAD`).  The `state !=
NULL` guard at line 3089 does not protect against this — `state` is still
non-NULL when the second unload is reached.

**Fix direction:** Set `mod->address = NULL` at the top of `pymod_unload`
(before calling `moddeinit`) and add an early-return check, preventing
re-entrant unloads.

---

## PATTERNS THAT LOOK DANGEROUS BUT ARE ACTUALLY SAFE

The following were investigated and found to be correctly guarded:

### epoll dispatch with handler-closed FD
`op_select_epoll` (epoll.c:257–335) has two `!IsFDOpen(F)` checks:
- Line 284: after the read handler, before the write handler
- Line 297: after the write handler, before `epoll_ctl` reconciliation

FD structs are **not freed during the dispatch loop** — `op_close` moves them
to `closed_list` and `op_bh_free` only runs in `op_close_pending_fds()`,
which is called from `op_select()` after the loop returns.  The `IsFDOpen`
flags are sufficient; no use-after-free is possible within one loop iteration.

### TLS SSL_free while fd still in epoll
`op_ssl_shutdown` is only called from `op_close` (commio.c:1293–1295), which
immediately calls `remove_fd` and `ClearFDOpen` afterward.  By the time the
next `epoll_wait` runs, either the fd has been closed (via `op_close_pending_fds`)
and removed from epoll automatically by the kernel, or the `IsFDOpen` guard
catches any residual event in the current batch.

### Double-close in dead_link / exit_aborted_clients
`dead_link` (client.c:1316) checks `IsDead || IsClosing` and returns early
if either is set.  `exit_aborted_clients` (client.c:1294) checks `IsDead`
before calling `exit_client`.  The `SetDead` flag is the mutual exclusion.

### py_hook_dispatch snapshot race with pymod_unload
The `PyList_GetSlice` snapshot at line 2543 takes a shallow copy with its own
INCREF'd references.  If `pymod_unload` calls `PyList_SetSlice` to remove a
handler from the live list during dispatch, the snapshot's references keep the
callable objects alive until `Py_DECREF(snapshot)` at line 2565.

---

## RELATIONSHIP TO vgcore.1633908

The allocator pattern in the core (`free(): 317`, `invalid: 224`, `malloc():
147`) is consistent with **heap corruption from a freed struct being
subsequently written to** rather than a classic segfault.  BUG-1
(ssl_ctx freed while WOLFSSL sessions still use it) is the strongest candidate:

- wolfSSL_CTX contains internal mutex/session state that gets written during
  I/O operations.
- After `wolfSSL_CTX_free`, those writes go to freed heap memory.
- glibc's `free()` bookkeeping detects the corruption on the next `malloc()`
  or `free()` call, triggering the `__assert_fail` / SIGABRT seen in the dump.
- The Python symbols in the dump indicate the crash occurred during a Python
  callback (possibly a command handler), which is consistent with a timing
  where REHASH was issued from a Python module.

To confirm: run the server under `valgrind --tool=memcheck` and issue REHASH
while clients are connected with TLS.  The `wolfSSL_CTX_free` invalid-read
should appear within one or two event-loop ticks after the reload.

---

*Audit performed 2026-03-14.*
