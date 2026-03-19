/*
 * ircd/pymod.c — embedded Python module bridge for Ophion IRC server
 *
 * Design overview
 * ---------------
 * The server embeds a single CPython interpreter.  Each .py module file is
 * imported as a top-level Python module.  The bridge exposes the IRC server
 * API to Python via a built-in extension module called "_ophion_ircd".
 * Python modules use the "ophion" package (python/ophion/__init__.py) which
 * wraps _ircd with a friendlier decorator-based API.
 *
 * Command trampolines
 * -------------------
 * struct Message requires C function pointers for its six handler slots
 * (UNREGISTERED, CLIENT, RCLIENT, SERVER, ENCAP, OPER).  Six static C
 * trampolines are defined — one per handler type.  Each trampoline calls
 * py_cmd_dispatch(handler_type, ...) which looks up the Python callable
 * stored in py_cmd_table keyed by (uppercase_cmd, handler_type).
 * The command name is available from msgbuf_p->cmd on every call, so no
 * extra context needs to be threaded through.
 *
 * Hook trampolines
 * ----------------
 * Each unique hook name used by any Python module gets one slot in
 * py_hook_registry[].  Up to PY_MAX_HOOK_NAMES distinct hook names are
 * supported.  A pool of PY_MAX_HOOK_NAMES static trampoline functions
 * (py_hook_tramp_N) is generated via the DEFINE_HOOK_TRAMP macro.
 * Each trampoline calls py_hook_dispatch(slot_index, data) which iterates
 * the Python callables stored for that slot and calls each one.
 *
 * Lifetime / GIL
 * --------------
 * The server is single-threaded; no GIL juggling is required.
 */

#include "stdinc.h"

#ifdef HAVE_PYTHON3

/* Python.h must be included before any standard headers it might conflict
 * with.  We suppress the "declared after use" pedantic warnings that some
 * versions of Python.h trigger.
 * Python 3.14 on modern glibc redefines _POSIX_C_SOURCE to an older value;
 * undefine it first to silence the redefinition warning. */
#undef _POSIX_C_SOURCE
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "pymod.h"
#include "modules.h"
#include "client.h"
#include "channel.h"
#include "send.h"
#include "hash.h"
#include "hook.h"
#include "logger.h"
#include "ircd.h"
#include "numeric.h"
#include "parse.h"
#include "msg.h"
#include "s_assert.h"
#include "snomask.h"
#include "s_user.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "ircd_defs.h"

/* =========================================================================
 * Forward declarations
 * ====================================================================== */

static void py_log_exception(const char *context);

/* =========================================================================
 * Internal state
 * ====================================================================== */

/* Map (cmd_upper, handler_type_int) → PyObject* callable */
static PyObject *py_cmd_table        = NULL;   /* dict */
/* Cached reference to ophion._make_hookdata(cap, hook_name) → HookData */
static PyObject *py_make_hookdata_fn = NULL;
/* Cached hook ID for "channel_join" — avoids a linear scan on every pseudo-join */
static int py_channel_join_hook_id   = -1;

/* Per-Python-module state stored in mod->address */
struct pymod_state {
	PyObject *module_obj;       /* the imported Python module object   */
	/* Commands registered by this module (for cleanup on unload).
	 * A list of (cmd_upper, handler_type) tuples. */
	PyObject *registered_cmds;  /* list of (str, int) tuples            */
	/* Hook callables held by this module: list of (slot_idx, callable) tuples. */
	PyObject *registered_hooks; /* list of (int, callable) tuples       */
	/* Timer names registered by this module: list of str */
	PyObject *registered_timers;
	/* Actual struct Message objects allocated for this module's commands.
	 * Stored as a PyCapsule list so we can free them on unload. */
	struct Message **cmd_msgs;
	int n_cmd_msgs;
};

/* =========================================================================
 * Hook trampoline pool
 * ====================================================================== */

#define PY_MAX_HOOK_NAMES  64

static struct {
	char     name[64];
	int      hook_id;
	PyObject *handlers;   /* Python list of callables */
	bool     active;
	bool     dispatching; /* reentrancy guard — set while handlers are running */
} py_hook_registry[PY_MAX_HOOK_NAMES];
static int py_hook_count = 0;

/*
 * Global Python dispatch depth counter.  Incremented by py_hook_dispatch()
 * and py_cmd_dispatch() on entry, decremented on exit.  All Python callbacks
 * (hooks and commands) run synchronously in the ircd event-loop thread, so
 * a plain int is sufficient.
 *
 * When the depth would exceed PY_MAX_DISPATCH_DEPTH we drop the invocation
 * and log a warning rather than letting an unconstrained call chain exhaust
 * CPython's C-recursion budget and trigger _Py_FatalErrorFunc / SIGABRT.
 *
 * CPython 3.12+ tracks C-level Python call depth with c_recursion_remaining,
 * starting at C_RECURSION_LIMIT (500).  Each Python method call through C
 * machinery (method_vectorcall_NOARGS etc.) decrements this counter.  A
 * typical hook dispatch cycle — _make_hookdata(), the handler itself, and
 * the attribute lookups the handler performs on the HookData object — uses
 * roughly 10–20 units.  Setting the depth limit at 50 therefore exhausted
 * the entire 500-unit budget, causing _Py_CheckRecursiveCall to call
 * Py_FatalError.  A limit of 20 keeps the budget consumption well below the
 * fatal threshold while still permitting deeply nested legitimate callbacks.
 */
static int py_dispatch_depth = 0;
#define PY_MAX_DISPATCH_DEPTH 20

/*
 * py_dispatch_enter — unified pre-dispatch safety gate.
 *
 * Checks, in order:
 *   1. Shutdown flag (do_shutdown): drop silently; Py_Finalize() is imminent.
 *   2. Logical depth limit (PY_MAX_DISPATCH_DEPTH): drop with warning.
 *   3. CPython C-recursion budget (Py_EnterRecursiveCall): drop with warning.
 *
 * Returns true if the dispatch may proceed.  On true return
 * Py_EnterRecursiveCall() has been called successfully and MUST be matched
 * by exactly one Py_LeaveRecursiveCall() on every subsequent exit path.
 * py_dispatch_depth is NOT incremented here; callers do that around the
 * actual Python call so that nested depth is tracked correctly.
 */
static bool
py_dispatch_enter(const char *kind, const char *name)
{
	/* Silent drop during shutdown: Py_Finalize() is about to run and
	 * starting new Python calls would deplete c_recursion_remaining. */
	if (do_shutdown)
		return false;

	if (py_dispatch_depth >= PY_MAX_DISPATCH_DEPTH) {
		ilog(L_MAIN, "pymod: dropping %s '%s' — dispatch depth limit "
		     "(%d) reached", kind, name, PY_MAX_DISPATCH_DEPTH);
		return false;
	}

	/* Ask CPython's own recursion tracker if budget remains.
	 * This is the last line of defence against the double-fatal SIGABRT:
	 * if c_recursion_remaining is near zero, Py_Finalize()'s
	 * flush_std_files() would trigger _Py_FatalErrorFunc → abort(). */
	if (Py_EnterRecursiveCall(" in Ophion dispatch")) {
		PyErr_Clear();
		ilog(L_MAIN, "pymod: dropping %s '%s' — Python recursion "
		     "budget exhausted", kind, name);
		return false;
	}

	return true;
}

/* Forward declaration */
static void py_hook_dispatch(int slot, void *data);

/* Generate 64 static trampoline functions.  Each knows its slot index. */
#define DEFINE_HOOK_TRAMP(N) \
	static void py_hook_tramp_##N(void *d) { py_hook_dispatch(N, d); }

DEFINE_HOOK_TRAMP(0)  DEFINE_HOOK_TRAMP(1)  DEFINE_HOOK_TRAMP(2)  DEFINE_HOOK_TRAMP(3)
DEFINE_HOOK_TRAMP(4)  DEFINE_HOOK_TRAMP(5)  DEFINE_HOOK_TRAMP(6)  DEFINE_HOOK_TRAMP(7)
DEFINE_HOOK_TRAMP(8)  DEFINE_HOOK_TRAMP(9)  DEFINE_HOOK_TRAMP(10) DEFINE_HOOK_TRAMP(11)
DEFINE_HOOK_TRAMP(12) DEFINE_HOOK_TRAMP(13) DEFINE_HOOK_TRAMP(14) DEFINE_HOOK_TRAMP(15)
DEFINE_HOOK_TRAMP(16) DEFINE_HOOK_TRAMP(17) DEFINE_HOOK_TRAMP(18) DEFINE_HOOK_TRAMP(19)
DEFINE_HOOK_TRAMP(20) DEFINE_HOOK_TRAMP(21) DEFINE_HOOK_TRAMP(22) DEFINE_HOOK_TRAMP(23)
DEFINE_HOOK_TRAMP(24) DEFINE_HOOK_TRAMP(25) DEFINE_HOOK_TRAMP(26) DEFINE_HOOK_TRAMP(27)
DEFINE_HOOK_TRAMP(28) DEFINE_HOOK_TRAMP(29) DEFINE_HOOK_TRAMP(30) DEFINE_HOOK_TRAMP(31)
DEFINE_HOOK_TRAMP(32) DEFINE_HOOK_TRAMP(33) DEFINE_HOOK_TRAMP(34) DEFINE_HOOK_TRAMP(35)
DEFINE_HOOK_TRAMP(36) DEFINE_HOOK_TRAMP(37) DEFINE_HOOK_TRAMP(38) DEFINE_HOOK_TRAMP(39)
DEFINE_HOOK_TRAMP(40) DEFINE_HOOK_TRAMP(41) DEFINE_HOOK_TRAMP(42) DEFINE_HOOK_TRAMP(43)
DEFINE_HOOK_TRAMP(44) DEFINE_HOOK_TRAMP(45) DEFINE_HOOK_TRAMP(46) DEFINE_HOOK_TRAMP(47)
DEFINE_HOOK_TRAMP(48) DEFINE_HOOK_TRAMP(49) DEFINE_HOOK_TRAMP(50) DEFINE_HOOK_TRAMP(51)
DEFINE_HOOK_TRAMP(52) DEFINE_HOOK_TRAMP(53) DEFINE_HOOK_TRAMP(54) DEFINE_HOOK_TRAMP(55)
DEFINE_HOOK_TRAMP(56) DEFINE_HOOK_TRAMP(57) DEFINE_HOOK_TRAMP(58) DEFINE_HOOK_TRAMP(59)
DEFINE_HOOK_TRAMP(60) DEFINE_HOOK_TRAMP(61) DEFINE_HOOK_TRAMP(62) DEFINE_HOOK_TRAMP(63)

static hookfn py_hook_trampolines[PY_MAX_HOOK_NAMES] = {
	py_hook_tramp_0,  py_hook_tramp_1,  py_hook_tramp_2,  py_hook_tramp_3,
	py_hook_tramp_4,  py_hook_tramp_5,  py_hook_tramp_6,  py_hook_tramp_7,
	py_hook_tramp_8,  py_hook_tramp_9,  py_hook_tramp_10, py_hook_tramp_11,
	py_hook_tramp_12, py_hook_tramp_13, py_hook_tramp_14, py_hook_tramp_15,
	py_hook_tramp_16, py_hook_tramp_17, py_hook_tramp_18, py_hook_tramp_19,
	py_hook_tramp_20, py_hook_tramp_21, py_hook_tramp_22, py_hook_tramp_23,
	py_hook_tramp_24, py_hook_tramp_25, py_hook_tramp_26, py_hook_tramp_27,
	py_hook_tramp_28, py_hook_tramp_29, py_hook_tramp_30, py_hook_tramp_31,
	py_hook_tramp_32, py_hook_tramp_33, py_hook_tramp_34, py_hook_tramp_35,
	py_hook_tramp_36, py_hook_tramp_37, py_hook_tramp_38, py_hook_tramp_39,
	py_hook_tramp_40, py_hook_tramp_41, py_hook_tramp_42, py_hook_tramp_43,
	py_hook_tramp_44, py_hook_tramp_45, py_hook_tramp_46, py_hook_tramp_47,
	py_hook_tramp_48, py_hook_tramp_49, py_hook_tramp_50, py_hook_tramp_51,
	py_hook_tramp_52, py_hook_tramp_53, py_hook_tramp_54, py_hook_tramp_55,
	py_hook_tramp_56, py_hook_tramp_57, py_hook_tramp_58, py_hook_tramp_59,
	py_hook_tramp_60, py_hook_tramp_61, py_hook_tramp_62, py_hook_tramp_63,
};

/* =========================================================================
 * Timer pool
 * ====================================================================== */

#define PY_MAX_TIMERS  64
#define PY_TIMER_INTERVAL_MAX  86400  /* 24 hours */

struct py_timer_slot {
	char             name[64];    /* unique name for this timer */
	PyObject        *callable;    /* Python callable (Py_INCREF'd) */
	struct ev_entry *ev;          /* ircd event handle, NULL when inactive */
	bool             active;
	bool             once;        /* true = one-shot, freed by ircd after fire */
};

static struct py_timer_slot py_timer_slots[PY_MAX_TIMERS];
static int                  py_timer_count = 0;

/*
 * py_timer_fire — C callback invoked by the ircd event loop.
 * arg points to the py_timer_slot that owns this timer.
 */
static void
py_timer_fire(void *arg)
{
	struct py_timer_slot *t = (struct py_timer_slot *)arg;
	if (!t->active || t->callable == NULL)
		goto cleanup;

	if (!py_dispatch_enter("timer", t->name))
		goto cleanup;

	/*
	 * Own the callable for the duration of the call.  If the timer fires
	 * a hook that triggers pymod_unload() for the owning module, the slot
	 * may be recycled and t->callable set to NULL while we are still
	 * inside PyObject_CallNoArgs.  Holding our own reference keeps the
	 * callable alive through that window.
	 */
	PyObject *callable = t->callable;
	Py_INCREF(callable);

	py_dispatch_depth++;
	PyObject *result = PyObject_CallNoArgs(callable);
	py_dispatch_depth--;

	Py_DECREF(callable);

	if (result == NULL)
		py_log_exception("timer callback");
	Py_XDECREF(result);
	Py_LeaveRecursiveCall();

cleanup:
	/*
	 * Always clean up one-shot timer slots, even when the call was
	 * dropped by py_dispatch_enter.  The ircd event loop frees the
	 * ev_entry after this callback returns; failing to null it here
	 * would leave the slot as a zombie that can never be reused.
	 */
	if (t->once) {
		t->ev = NULL;
		Py_XDECREF(t->callable);
		t->callable = NULL;
		t->active   = false;
	}
}

/*
 * py_timer_find_or_alloc — find an existing active slot by name, find a free
 * inactive slot, or allocate the next unused slot in the pool.
 * Returns NULL if the pool is exhausted.
 */
static struct py_timer_slot *
py_timer_find_or_alloc(const char *name)
{
	/* Look for an existing active slot with this name (replace it) */
	for (int i = 0; i < py_timer_count; i++) {
		if (py_timer_slots[i].active &&
		    strncmp(py_timer_slots[i].name, name, 63) == 0)
			return &py_timer_slots[i];
	}
	/* Reuse an inactive slot */
	for (int i = 0; i < py_timer_count; i++) {
		if (!py_timer_slots[i].active)
			return &py_timer_slots[i];
	}
	/* Extend the pool */
	if (py_timer_count >= PY_MAX_TIMERS)
		return NULL;
	return &py_timer_slots[py_timer_count++];
}

/* =========================================================================
 * Error helpers
 * ====================================================================== */

static void
py_log_exception(const char *context)
{
	if (!PyErr_Occurred())
		return;

#if PY_VERSION_HEX >= 0x030c0000
	/*
	 * Python 3.12+: use the new single-exception API.  PyErr_Fetch /
	 * PyErr_NormalizeException are deprecated and their internal layout
	 * changed; using the new API avoids the deprecated-API path and is
	 * more robust against the re-entrant-fatal crash pattern.
	 */
	PyObject *exc = PyErr_GetRaisedException();  /* new reference, clears indicator */
	if (exc == NULL)
		return;

	bool is_recursion = PyErr_GivenExceptionMatches(exc, PyExc_RecursionError);

	const char *type_name = "(unknown)";
	const char *msg       = "(unknown error)";
	PyObject *type_str = NULL, *val_str = NULL;

	if (!is_recursion) {
		/* Extract type name safely */
		PyObject *tp = PyObject_Type(exc);
		if (tp != NULL) {
			type_str = PyObject_GetAttrString(tp, "__name__");
			Py_DECREF(tp);
			if (type_str == NULL) PyErr_Clear();
		}
		if (type_str) {
			const char *t = PyUnicode_AsUTF8(type_str);
			if (t) type_name = t; else PyErr_Clear();
		}

		/* Extract message from str(exc) */
		val_str = PyObject_Str(exc);
		if (val_str == NULL)
			PyErr_Clear();
		if (val_str) {
			const char *t = PyUnicode_AsUTF8(val_str);
			if (t) msg = t; else PyErr_Clear();
		}
	} else {
		type_name = "RecursionError";
		msg       = "maximum recursion depth exceeded";
	}

	ilog(L_MAIN, "Python error in %s: %s: %s", context, type_name, msg);
	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	                       "Python error in %s: %s: %s", context, type_name, msg);

	Py_XDECREF(type_str);
	Py_XDECREF(val_str);
	Py_XDECREF(exc);
	PyErr_Clear();

#else
	/*
	 * Python 3.8–3.11: use the classic PyErr_Fetch / Normalize API.
	 *
	 * When the exception is a RecursionError we may be inside CPython's
	 * recursion headroom zone (c_recursion_remaining near zero).  Calling
	 * PyErr_NormalizeException() or PyObject_Str() in that state executes
	 * Python bytecode and can itself trigger _Py_CheckRecursiveCall →
	 * Py_FatalError → re-entrant fatal_error → SIGABRT.  Bypass those
	 * calls and use a static message instead.
	 */
	PyObject *type, *value, *tb;
	PyErr_Fetch(&type, &value, &tb);

	bool is_recursion = (type != NULL &&
	                     PyErr_GivenExceptionMatches(type, PyExc_RecursionError));

	const char *type_name = "(unknown)";
	const char *msg       = "(unknown error)";
	PyObject *type_name_str = NULL, *val_str = NULL;

	if (!is_recursion) {
		PyErr_NormalizeException(&type, &value, &tb);

		/* Extract type __name__ */
		if (type != NULL) {
			type_name_str = PyObject_GetAttrString(type, "__name__");
			if (type_name_str == NULL) PyErr_Clear();
		}
		if (type_name_str) {
			const char *t = PyUnicode_AsUTF8(type_name_str);
			if (t) type_name = t; else PyErr_Clear();
		}

		val_str = PyObject_Str(value);
		if (val_str == NULL)
			PyErr_Clear();
		if (val_str) {
			const char *t = PyUnicode_AsUTF8(val_str);
			if (t) msg = t; else PyErr_Clear();
		}
	} else {
		type_name = "RecursionError";
		msg       = "maximum recursion depth exceeded";
	}

	ilog(L_MAIN, "Python error in %s: %s: %s", context, type_name, msg);
	sendto_realops_snomask(SNO_GENERAL, L_ALL,
	                       "Python error in %s: %s: %s", context, type_name, msg);

	Py_XDECREF(type_name_str);
	Py_XDECREF(val_str);
	Py_XDECREF(type);
	Py_XDECREF(value);
	Py_XDECREF(tb);
	/* Ensure no exception leaks out of this function. */
	PyErr_Clear();
#endif
}

/* =========================================================================
 * _ophion_ircd C extension — IRC API exposed to Python
 * ====================================================================== */

/*
 * Client capsule type tag.  We use this string as the name argument to
 * PyCapsule so that Python code cannot accidentally pass the wrong type.
 */
static const char PY_CLIENT_CAPSULE[] = "ophion.Client*";
static const char PY_CHANNEL_CAPSULE[] = "ophion.Channel*";

/* Wrap a struct Client* as a PyCapsule (no destructor — the ircd owns it). */
static PyObject *
client_to_capsule(struct Client *c)
{
	if (c == NULL) {
		Py_RETURN_NONE;
	}
	return PyCapsule_New(c, PY_CLIENT_CAPSULE, NULL);
}

static struct Client *
capsule_to_client(PyObject *cap)
{
	if (cap == NULL || cap == Py_None)
		return NULL;
	return (struct Client *)PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
}

static PyObject *
channel_to_capsule(struct Channel *ch)
{
	if (ch == NULL) {
		Py_RETURN_NONE;
	}
	return PyCapsule_New(ch, PY_CHANNEL_CAPSULE, NULL);
}

static struct Channel *
capsule_to_channel(PyObject *cap)
{
	if (cap == NULL || cap == Py_None)
		return NULL;
	return (struct Channel *)PyCapsule_GetPointer(cap, PY_CHANNEL_CAPSULE);
}

/* _ircd.sendto_one(client_cap, text) */
static PyObject *
_ircd_sendto_one(PyObject *self, PyObject *args)
{
	PyObject *cap;
	const char *text;

	(void)self;
	if (!PyArg_ParseTuple(args, "Os", &cap, &text))
		return NULL;

	struct Client *client = capsule_to_client(cap);
	if (client == NULL) {
		PyErr_SetString(PyExc_ValueError, "invalid client capsule");
		return NULL;
	}

	/* Bound to IRC line limit to prevent oversized strings reaching
	 * the send-buffer path unchanged. */
	char safe_text[BUFSIZE];
	op_strlcpy(safe_text, text, sizeof(safe_text));
	sendto_one(client, "%s", safe_text);
	Py_RETURN_NONE;
}

/* _ircd.find_client(name) → client_cap | None */
static PyObject *
_ircd_find_client(PyObject *self, PyObject *args)
{
	const char *name;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &name))
		return NULL;
	return client_to_capsule(find_client(name));
}

/* _ircd.find_named_client(name) → client_cap | None */
static PyObject *
_ircd_find_named_client(PyObject *self, PyObject *args)
{
	const char *name;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &name))
		return NULL;
	return client_to_capsule(find_named_client(name));
}

/* _ircd.find_channel(name) → channel_cap | None */
static PyObject *
_ircd_find_channel(PyObject *self, PyObject *args)
{
	const char *name;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &name))
		return NULL;
	return channel_to_capsule(find_channel(name));
}

/* _ircd.me_name() → str */
static PyObject *
_ircd_me_name(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	return PyUnicode_FromString(me.name);
}

/* _ircd.me_id() → str */
static PyObject *
_ircd_me_id(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	return PyUnicode_FromString(me.id);
}

/* _ircd.ilog(level_int, msg) */
static PyObject *
_ircd_ilog(PyObject *self, PyObject *args)
{
	int level;
	const char *msg;
	(void)self;
	if (!PyArg_ParseTuple(args, "is", &level, &msg))
		return NULL;
	/* Reject invalid log levels — ilog() has no bounds checking. */
	if (level != L_MAIN && level != L_SERVER) {
		PyErr_Format(PyExc_ValueError,
		             "invalid log level %d (use L_MAIN or L_SERVER)", level);
		return NULL;
	}
	char safe_msg[BUFSIZE];
	op_strlcpy(safe_msg, msg, sizeof(safe_msg));
	ilog(level, "pymod: %s", safe_msg);
	Py_RETURN_NONE;
}

/* _ircd.snote(msg) — send server notice to operators */
static PyObject *
_ircd_snote(PyObject *self, PyObject *args)
{
	const char *msg;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &msg))
		return NULL;
	char safe_msg[BUFSIZE];
	op_strlcpy(safe_msg, msg, sizeof(safe_msg));
	sendto_realops_snomask(SNO_GENERAL, L_ALL, "pymod: %s", safe_msg);
	Py_RETURN_NONE;
}

/* Client attribute accessors — _ircd.client_get_*(cap) */
#define CLIENT_STR_ATTR(fn_name, field) \
static PyObject * \
fn_name(PyObject *self, PyObject *args) { \
	PyObject *cap; (void)self; \
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL; \
	struct Client *c = capsule_to_client(cap); \
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; } \
	return PyUnicode_FromString(c->field ? c->field : ""); \
}

CLIENT_STR_ATTR(_ircd_client_name,     name)
CLIENT_STR_ATTR(_ircd_client_host,     host)
CLIENT_STR_ATTR(_ircd_client_sockhost, sockhost)
CLIENT_STR_ATTR(_ircd_client_info,     info)
CLIENT_STR_ATTR(_ircd_client_id,       id)

static PyObject *
_ircd_client_username(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyUnicode_FromString(c->username[0] ? c->username : "");
}

static PyObject *
_ircd_client_suser(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	const char *su = (c->user && c->user->suser[0]) ? c->user->suser : "";
	return PyUnicode_FromString(su);
}

static PyObject *
_ircd_client_is_oper(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyBool_FromLong(IsOper(c) ? 1 : 0);
}

static PyObject *
_ircd_client_is_server(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyBool_FromLong(IsServer(c) ? 1 : 0);
}

static PyObject *
_ircd_client_is_person(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyBool_FromLong(IsPerson(c) ? 1 : 0);
}

static PyObject *
_ircd_client_is_myconnect(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyBool_FromLong(MyConnect(c) ? 1 : 0);
}

/* Channel attribute accessors */
static PyObject *
_ircd_channel_name(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyUnicode_FromString(ch->chname);
}

static PyObject *
_ircd_channel_topic(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyUnicode_FromString(ch->topic ? ch->topic : "");
}

static PyObject *
_ircd_channel_member_count(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyLong_FromLong((long)op_dlink_list_length(&ch->members));
}

/* _ircd.all_channels() → list of all channel capsules.
 * Iterates global_channel_list and returns a Python list so that Python
 * modules can broadcast to every channel (e.g. news auto-post). */
static PyObject *
_ircd_all_channels(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, global_channel_list.head) {
		struct Channel *ch = ptr->data;
		PyObject *cap = channel_to_capsule(ch);
		if (cap) {
			int rc = PyList_Append(list, cap);
			Py_DECREF(cap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* Hook data extractors — called from Python hook handlers to unpack the
 * opaque void* data pointer into named fields. */

/* _ircd.hook_data_client(data_int) → {'client': cap, 'target': cap, ...}
 * Works for hook_data_client structs (doing_whois, etc.). */
static PyObject *
_ircd_hook_data_client(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_client *d = (hook_data_client *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *c = client_to_capsule(d->client);
	PyObject *t = client_to_capsule(d->target);
	PyObject *ch = channel_to_capsule(d->chptr);
	PyObject *approved = PyLong_FromLong(d->approved);
	if (!c || !t || !ch || !approved) {
		Py_DECREF(dict);
		Py_XDECREF(c); Py_XDECREF(t); Py_XDECREF(ch); Py_XDECREF(approved);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "client",   c)        == 0);
	ok &= (PyDict_SetItemString(dict, "target",   t)        == 0);
	ok &= (PyDict_SetItemString(dict, "chptr",    ch)       == 0);
	ok &= (PyDict_SetItemString(dict, "approved", approved) == 0);
	Py_DECREF(c); Py_DECREF(t); Py_DECREF(ch); Py_DECREF(approved);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_channel_activity(data_cap) → {'client': cap, 'chptr': cap} */
static PyObject *
_ircd_hook_data_channel_activity(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_channel_activity *d = (hook_data_channel_activity *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *c  = client_to_capsule(d->client);
	PyObject *ch = channel_to_capsule(d->chptr);
	PyObject *k  = d->key ? PyUnicode_FromString(d->key) : (Py_INCREF(Py_None), Py_None);
	if (!c || !ch || !k) {
		Py_DECREF(dict);
		Py_XDECREF(c); Py_XDECREF(ch); Py_XDECREF(k);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "client", c)  == 0);
	ok &= (PyDict_SetItemString(dict, "chptr",  ch) == 0);
	ok &= (PyDict_SetItemString(dict, "key",    k)  == 0);
	Py_DECREF(c); Py_DECREF(ch); Py_DECREF(k);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_generic(data_cap) → {'client': cap}
 * Used for simple hooks that only pass a single Client (e.g. new_local_user). */
static PyObject *
_ircd_hook_data_generic(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	/* Most "simple" hooks use hook_data where client is the first field. */
	struct Client **cp = (struct Client **)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *c = client_to_capsule(*cp);
	if (!c) {
		Py_DECREF(dict);
		return NULL;
	}
	if (PyDict_SetItemString(dict, "client", c) != 0) {
		Py_DECREF(c); Py_DECREF(dict); return NULL;
	}
	Py_DECREF(c);
	return dict;
}

/* _ircd.hook_data_privmsg_channel(data_cap) → dict */
static PyObject *
_ircd_hook_data_privmsg_channel(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_privmsg_channel *d = (hook_data_privmsg_channel *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *src = client_to_capsule(d->source_p);
	PyObject *ch  = channel_to_capsule(d->chptr);
	PyObject *text     = d->text ? PyUnicode_FromString(d->text) : (Py_INCREF(Py_None), Py_None);
	PyObject *msgtype  = PyLong_FromLong(d->msgtype);
	PyObject *approved = PyLong_FromLong(d->approved);
	if (!src || !ch || !text || !msgtype || !approved) {
		Py_DECREF(dict);
		Py_XDECREF(src); Py_XDECREF(ch); Py_XDECREF(text);
		Py_XDECREF(msgtype); Py_XDECREF(approved);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "source_p", src)      == 0);
	ok &= (PyDict_SetItemString(dict, "chptr",    ch)       == 0);
	ok &= (PyDict_SetItemString(dict, "text",     text)     == 0);
	ok &= (PyDict_SetItemString(dict, "msgtype",  msgtype)  == 0);
	ok &= (PyDict_SetItemString(dict, "approved", approved) == 0);
	Py_DECREF(src); Py_DECREF(ch); Py_DECREF(text); Py_DECREF(msgtype); Py_DECREF(approved);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_privmsg_user(data_cap) → dict */
static PyObject *
_ircd_hook_data_privmsg_user(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_privmsg_user *d = (hook_data_privmsg_user *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *src = client_to_capsule(d->source_p);
	PyObject *tgt = client_to_capsule(d->target_p);
	PyObject *text     = d->text ? PyUnicode_FromString(d->text) : (Py_INCREF(Py_None), Py_None);
	PyObject *msgtype  = PyLong_FromLong(d->msgtype);
	PyObject *approved = PyLong_FromLong(d->approved);
	if (!src || !tgt || !text || !msgtype || !approved) {
		Py_DECREF(dict);
		Py_XDECREF(src); Py_XDECREF(tgt); Py_XDECREF(text);
		Py_XDECREF(msgtype); Py_XDECREF(approved);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "source_p", src)      == 0);
	ok &= (PyDict_SetItemString(dict, "target_p", tgt)      == 0);
	ok &= (PyDict_SetItemString(dict, "text",     text)     == 0);
	ok &= (PyDict_SetItemString(dict, "msgtype",  msgtype)  == 0);
	ok &= (PyDict_SetItemString(dict, "approved", approved) == 0);
	Py_DECREF(src); Py_DECREF(tgt); Py_DECREF(text); Py_DECREF(msgtype); Py_DECREF(approved);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_account_login(data_cap) → dict */
static PyObject *
_ircd_hook_data_account_login(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_account_login *d = (hook_data_account_login *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *src = client_to_capsule(d->source_p);
	PyObject *acc = d->account_name ? PyUnicode_FromString(d->account_name) : (Py_INCREF(Py_None), Py_None);
	if (!src || !acc) {
		Py_DECREF(dict);
		Py_XDECREF(src); Py_XDECREF(acc);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "source_p",     src) == 0);
	ok &= (PyDict_SetItemString(dict, "account_name", acc) == 0);
	Py_DECREF(src); Py_DECREF(acc);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_client_exit(data_cap) → dict */
static PyObject *
_ircd_hook_data_client_exit(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_client_exit *d = (hook_data_client_exit *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *ll  = client_to_capsule(d->local_link);
	PyObject *tgt = client_to_capsule(d->target);
	PyObject *frm = client_to_capsule(d->from);
	PyObject *cmt = d->comment ? PyUnicode_FromString(d->comment) : (Py_INCREF(Py_None), Py_None);
	if (!ll || !tgt || !frm || !cmt) {
		Py_DECREF(dict);
		Py_XDECREF(ll); Py_XDECREF(tgt); Py_XDECREF(frm); Py_XDECREF(cmt);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "local_link", ll)  == 0);
	ok &= (PyDict_SetItemString(dict, "target",     tgt) == 0);
	ok &= (PyDict_SetItemString(dict, "from",       frm) == 0);
	ok &= (PyDict_SetItemString(dict, "comment",    cmt) == 0);
	Py_DECREF(ll); Py_DECREF(tgt); Py_DECREF(frm); Py_DECREF(cmt);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_umode_changed(data_cap) → dict
 * Used for the umode_changed hook: client, oldumodes (int), oldsnomask (int). */
static PyObject *
_ircd_hook_data_umode_changed(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_umode_changed *d = (hook_data_umode_changed *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *c   = client_to_capsule(d->client);
	PyObject *old = PyLong_FromUnsignedLong((unsigned long)d->oldumodes);
	PyObject *osn = PyLong_FromUnsignedLong((unsigned long)d->oldsnomask);
	if (!c || !old || !osn) {
		Py_DECREF(dict);
		Py_XDECREF(c); Py_XDECREF(old); Py_XDECREF(osn);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "client",     c)   == 0);
	ok &= (PyDict_SetItemString(dict, "oldumodes",  old) == 0);
	ok &= (PyDict_SetItemString(dict, "oldsnomask", osn) == 0);
	Py_DECREF(c); Py_DECREF(old); Py_DECREF(osn);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_channel_approval(data_cap) → dict
 * Used for hooks like channel_ban, can_kick, channel_modes_set.
 * Exposes client, chptr, target, approved, dir, modestr, error fields. */
static PyObject *
_ircd_hook_data_channel_approval(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_channel_approval *d = (hook_data_channel_approval *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *cl  = client_to_capsule(d->client);
	PyObject *ch  = channel_to_capsule(d->chptr);
	PyObject *tgt = client_to_capsule(d->target);
	PyObject *app = PyLong_FromLong(d->approved);
	PyObject *dir = PyLong_FromLong(d->dir);
	PyObject *ms  = d->modestr ? PyUnicode_FromString(d->modestr)
	                            : (Py_INCREF(Py_None), Py_None);
	PyObject *err = d->error   ? PyUnicode_FromString(d->error)
	                            : (Py_INCREF(Py_None), Py_None);
	if (!cl || !ch || !tgt || !app || !dir || !ms || !err) {
		Py_DECREF(dict);
		Py_XDECREF(cl); Py_XDECREF(ch); Py_XDECREF(tgt);
		Py_XDECREF(app); Py_XDECREF(dir); Py_XDECREF(ms); Py_XDECREF(err);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "client",   cl)  == 0);
	ok &= (PyDict_SetItemString(dict, "chptr",    ch)  == 0);
	ok &= (PyDict_SetItemString(dict, "target",   tgt) == 0);
	ok &= (PyDict_SetItemString(dict, "approved", app) == 0);
	ok &= (PyDict_SetItemString(dict, "dir",      dir) == 0);
	ok &= (PyDict_SetItemString(dict, "modestr",  ms)  == 0);
	ok &= (PyDict_SetItemString(dict, "error",    err) == 0);
	Py_DECREF(cl); Py_DECREF(ch); Py_DECREF(tgt);
	Py_DECREF(app); Py_DECREF(dir); Py_DECREF(ms); Py_DECREF(err);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* _ircd.hook_data_client_quit(data_cap) → dict
 * Used for client_quit hook: client, reason, orig_reason strings. */
static PyObject *
_ircd_hook_data_client_quit(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr) return NULL;

	hook_data_client_quit *d = (hook_data_client_quit *)ptr;
	PyObject *dict = PyDict_New();
	if (!dict) return NULL;
	PyObject *c   = client_to_capsule(d->client);
	PyObject *r   = d->reason      ? PyUnicode_FromString(d->reason)
	                               : (Py_INCREF(Py_None), Py_None);
	PyObject *or_ = d->orig_reason ? PyUnicode_FromString(d->orig_reason)
	                               : (Py_INCREF(Py_None), Py_None);
	if (!c || !r || !or_) {
		Py_DECREF(dict);
		Py_XDECREF(c); Py_XDECREF(r); Py_XDECREF(or_);
		return NULL;
	}
	int ok = 1;
	ok &= (PyDict_SetItemString(dict, "client",      c)   == 0);
	ok &= (PyDict_SetItemString(dict, "reason",      r)   == 0);
	ok &= (PyDict_SetItemString(dict, "orig_reason", or_) == 0);
	Py_DECREF(c); Py_DECREF(r); Py_DECREF(or_);
	if (!ok) { Py_DECREF(dict); return NULL; }
	return dict;
}

/* =========================================================================
 * Timer API — _ircd.schedule / schedule_once / cancel_timer
 * ====================================================================== */

/*
 * Internal helper shared by _ircd_schedule and _ircd_schedule_once.
 * Registers a repeating (once=false) or one-shot (once=true) timer.
 */
static PyObject *
py_do_schedule(PyObject *args, bool once)
{
	const char *name;
	PyObject   *callable;
	int         interval;

	if (!PyArg_ParseTuple(args, "sOi", &name, &callable, &interval))
		return NULL;

	if (!PyCallable_Check(callable)) {
		PyErr_SetString(PyExc_TypeError, "fn must be callable");
		return NULL;
	}
	if (interval < 1 || interval > PY_TIMER_INTERVAL_MAX) {
		PyErr_Format(PyExc_ValueError,
		             "interval must be between 1 and %d seconds",
		             PY_TIMER_INTERVAL_MAX);
		return NULL;
	}

	/* Safe-copy name so we can null-terminate at 63 chars */
	char safe_name[64];
	op_strlcpy(safe_name, name, sizeof(safe_name));

	struct py_timer_slot *slot = py_timer_find_or_alloc(safe_name);
	if (slot == NULL) {
		PyErr_Format(PyExc_RuntimeError,
		             "Python timer pool exhausted (max %d timers)",
		             PY_MAX_TIMERS);
		return NULL;
	}

	/* Cancel any existing timer occupying this slot */
	if (slot->active && slot->ev != NULL) {
		op_event_delete(slot->ev);
		slot->ev = NULL;
	}
	Py_XDECREF(slot->callable);

	op_strlcpy(slot->name, safe_name, sizeof(slot->name));
	Py_INCREF(callable);
	slot->callable = callable;
	slot->active   = true;
	slot->once     = once;

	if (once)
		slot->ev = op_event_addonce(safe_name, py_timer_fire,
		                            slot, (time_t)interval);
	else
		slot->ev = op_event_add(safe_name, py_timer_fire,
		                        slot, (time_t)interval);

	if (slot->ev == NULL) {
		/* Event allocation failed — clean up the slot so it doesn't
		 * remain stuck as an active zombie with no backing event. */
		Py_DECREF(slot->callable);
		slot->callable = NULL;
		slot->active   = false;
		PyErr_NoMemory();
		return NULL;
	}

	Py_RETURN_NONE;
}

/* _ircd.schedule(name, fn, interval) — repeating timer */
static PyObject *
_ircd_schedule(PyObject *self, PyObject *args)
{
	(void)self;
	return py_do_schedule(args, false);
}

/* _ircd.schedule_once(name, fn, delay) — one-shot timer */
static PyObject *
_ircd_schedule_once(PyObject *self, PyObject *args)
{
	(void)self;
	return py_do_schedule(args, true);
}

/* _ircd.cancel_timer(name) → True if found and cancelled, False otherwise */
static PyObject *
_ircd_cancel_timer(PyObject *self, PyObject *args)
{
	const char *name;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &name))
		return NULL;

	for (int i = 0; i < py_timer_count; i++) {
		struct py_timer_slot *t = &py_timer_slots[i];
		if (t->active && strncmp(t->name, name, 63) == 0) {
			if (t->ev != NULL) {
				op_event_delete(t->ev);
				t->ev = NULL;
			}
			Py_XDECREF(t->callable);
			t->callable = NULL;
			t->active   = false;
			Py_RETURN_TRUE;
		}
	}
	Py_RETURN_FALSE;
}

/* =========================================================================
 * Mutable client API
 * ====================================================================== */

/*
 * _ircd.client_set_suser(cap, account)
 *
 * Set the services account name on a local client and fire h_account_login
 * so that subsystems (Discord bridge, property restore, etc.) react.
 * Pass an empty string to clear the account (log out).
 * Only valid for local, fully-registered persons.
 */
static PyObject *
_ircd_client_set_suser(PyObject *self, PyObject *args)
{
	PyObject   *cap;
	const char *account;
	(void)self;
	if (!PyArg_ParseTuple(args, "Os", &cap, &account))
		return NULL;

	struct Client *c = capsule_to_client(cap);
	if (c == NULL || c->user == NULL) {
		PyErr_SetString(PyExc_ValueError,
		                "invalid client or client has no user struct");
		return NULL;
	}
	if (!IsPerson(c)) {
		PyErr_SetString(PyExc_ValueError,
		                "client is not a registered person");
		return NULL;
	}
	if (!MyConnect(c)) {
		PyErr_SetString(PyExc_ValueError,
		                "can only set suser on local clients "
		                "(setting it on remote clients causes S2S desync)");
		return NULL;
	}
	if (strlen(account) > NICKLEN) {
		PyErr_SetString(PyExc_ValueError,
		                "account name exceeds maximum nick length");
		return NULL;
	}

	op_strlcpy(c->user->suser, account, sizeof(c->user->suser));

	/* Fire hook so consumers react correctly */
	hook_data_account_login hdata;
	hdata.source_p     = c;
	hdata.account_name = account[0] ? account : NULL;
	call_hook(h_account_login, &hdata);

	Py_RETURN_NONE;
}

/*
 * _ircd.client_set_vhost(cap, host)
 *
 * Change the displayed hostname of a local client.  Broadcasts CHGHOST
 * (or QUIT+JOIN sequences for clients without chghost cap) as needed.
 * host must pass valid_hostname() validation.
 */
static PyObject *
_ircd_client_set_vhost(PyObject *self, PyObject *args)
{
	PyObject   *cap;
	const char *host;
	(void)self;
	if (!PyArg_ParseTuple(args, "Os", &cap, &host))
		return NULL;

	struct Client *c = capsule_to_client(cap);
	if (c == NULL) {
		PyErr_SetString(PyExc_ValueError, "invalid client capsule");
		return NULL;
	}
	if (!IsPerson(c) || !MyConnect(c)) {
		PyErr_SetString(PyExc_ValueError,
		                "client must be a local connected person");
		return NULL;
	}
	if (!valid_hostname(host)) {
		PyErr_SetString(PyExc_ValueError,
		                "host fails valid_hostname() check "
		                "(must be a valid IRC hostname)");
		return NULL;
	}

	/* change_nick_user_host handles CHGHOST broadcast and channel notifications */
	change_nick_user_host(c, c->name, c->username, host,
	                      c->tsinfo, "%s", c->info);
	Py_RETURN_NONE;
}

/*
 * _ircd.client_disconnect(cap, reason)
 *
 * Disconnect a local client with the given reason string.
 * After this call the capsule is invalid; do not use the Client proxy again.
 * Only local clients can be disconnected; remote clients must be KILLed via S2S.
 */
static PyObject *
_ircd_client_disconnect(PyObject *self, PyObject *args)
{
	PyObject   *cap;
	const char *reason;
	(void)self;
	if (!PyArg_ParseTuple(args, "Os", &cap, &reason))
		return NULL;

	struct Client *c = capsule_to_client(cap);
	if (c == NULL) {
		PyErr_SetString(PyExc_ValueError, "invalid client capsule");
		return NULL;
	}
	if (!MyConnect(c)) {
		PyErr_SetString(PyExc_ValueError,
		                "can only disconnect local clients");
		return NULL;
	}

	/* Truncate reason to prevent overflows in downstream formatting */
	char safe_reason[512];
	op_strlcpy(safe_reason, reason, sizeof(safe_reason));

	exit_client(c, c, &me, safe_reason);
	Py_RETURN_NONE;
}

/* =========================================================================
 * Mutable channel API
 * ====================================================================== */

/*
 * _ircd.channel_set_topic(ch_cap, setter, text)
 *
 * Set the topic on a channel and notify all local members.
 * setter is a "nick!user@host" or "nick" string shown in TOPIC broadcasts.
 * text is truncated to TOPICLEN automatically.
 */
static PyObject *
_ircd_channel_set_topic(PyObject *self, PyObject *args)
{
	PyObject   *cap;
	const char *topic_setter;
	const char *text;
	(void)self;
	if (!PyArg_ParseTuple(args, "Oss", &cap, &topic_setter, &text))
		return NULL;

	struct Channel *ch = capsule_to_channel(cap);
	if (ch == NULL) {
		PyErr_SetString(PyExc_ValueError, "invalid channel capsule");
		return NULL;
	}

	char safe_topic[TOPICLEN + 1];
	op_strlcpy(safe_topic, text, sizeof(safe_topic));

	char safe_setter[USERHOST_REPLYLEN];
	op_strlcpy(safe_setter, topic_setter, sizeof(safe_setter));

	set_channel_topic(ch, safe_topic, safe_setter, op_current_time());

	/* Notify local channel members of the new topic */
	sendto_channel_local(NULL, ALL_MEMBERS, ch,
	                     ":%s TOPIC %s :%s",
	                     safe_setter, ch->chname,
	                     ch->topic ? ch->topic : "");
	Py_RETURN_NONE;
}

/* sendto_channel_local wrapper:
 * _ircd.sendto_channel_local(channel_cap, text) */
static PyObject *
_ircd_sendto_channel_local(PyObject *self, PyObject *args)
{
	PyObject *cap;
	const char *text;
	(void)self;
	if (!PyArg_ParseTuple(args, "Os", &cap, &text))
		return NULL;

	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) {
		PyErr_SetString(PyExc_ValueError, "invalid channel capsule");
		return NULL;
	}

	char safe_text[BUFSIZE];
	op_strlcpy(safe_text, text, sizeof(safe_text));
	sendto_channel_local(NULL, ALL_MEMBERS, ch, "%s", safe_text);
	Py_RETURN_NONE;
}

/* =========================================================================
 * Pseudo-client API — create / destroy / message phantom local clients
 * =========================================================================
 *
 * These functions let Python modules introduce a phantom local client that
 * is owned by this server (servptr = &me), has no real socket, and is
 * automatically marked as a network service (FLAGS_SERVICE | UMODE_SERVICE).
 * The phantom client:
 *   • cannot be kicked (ERR_ISCHANSERVICE)
 *   • bypasses channel flood/ban/moderation checks
 *   • is excluded from ping-timeout checks
 *   • does not consume target change slots
 */

/*
 * _ircd_make_pseudo_client(nick, user, host, realname)
 *
 * Create a phantom local client attached to this server.  Returns a client
 * capsule on success, or None if the nick is already in use.
 */
static PyObject *
_ircd_make_pseudo_client(PyObject *self, PyObject *args)
{
	(void)self;
	const char *nick, *user, *host, *realname;
	if (!PyArg_ParseTuple(args, "ssss", &nick, &user, &host, &realname))
		return NULL;

	/* Validate field lengths before touching any IRC data structures.
	 * op_strlcpy truncates silently — if Python passes an oversized nick
	 * the hash key would be added under the long name while client_p->name
	 * stores the truncated version, corrupting the nick table. */
	if (strlen(nick) > NICKLEN) {
		PyErr_Format(PyExc_ValueError,
		             "nick exceeds NICKLEN (%d)", NICKLEN);
		return NULL;
	}
	if (strlen(user) > USERLEN) {
		PyErr_Format(PyExc_ValueError,
		             "user exceeds USERLEN (%d)", USERLEN);
		return NULL;
	}
	if (strlen(host) > HOSTLEN) {
		PyErr_Format(PyExc_ValueError,
		             "host exceeds HOSTLEN (%d)", HOSTLEN);
		return NULL;
	}
	if (strlen(realname) > REALLEN) {
		PyErr_Format(PyExc_ValueError,
		             "realname exceeds REALLEN (%d)", REALLEN);
		return NULL;
	}

	/* Guard: me.serv is NULL until server identity setup completes.
	 * load_all_modules() runs before make_server(&me) in ircd.c, so
	 * modinit() calls that reach here during startup would dereference
	 * a NULL me.serv pointer.  Return None so the caller falls back
	 * gracefully (same as the "nick already in use" path). */
	if (me.serv == NULL)
		Py_RETURN_NONE;

	/* Reject if a client with this nick already exists. */
	if (find_named_client(nick)) {
		Py_RETURN_NONE;
	}

	struct Client *client_p = make_client(NULL);

	op_strlcpy(client_p->name,     nick,     sizeof(client_p->name));
	op_strlcpy(client_p->username, user,     USERLEN + 1);
	op_strlcpy(client_p->host,     host,     HOSTLEN + 1);
	op_strlcpy(client_p->orighost, host,     HOSTLEN + 1);
	op_strlcpy(client_p->info,     realname, REALLEN + 1);

	client_p->tsinfo   = op_current_time();
	client_p->hopcount = 0;

	struct User *u = make_user(client_p);
	(void)u;

	/* Assign a unique UID. */
	op_strlcpy(client_p->id, generate_uid(), sizeof(client_p->id));
	add_to_id_hash(client_p->id, client_p);
	add_to_client_hash(client_p->name, client_p);   /* use stored copy, not raw Python str */
	add_to_hostname_hash(client_p->host, client_p); /* ditto */

	/* Move from unknown_list → lclient_list and mark as full client. */
	op_dlinkMoveNode(&client_p->localClient->tnode, &unknown_list, &lclient_list);
	SetClient(client_p);

	/* Attach to this server. */
	client_p->servptr = &me;
	op_dlinkAdd(client_p, &client_p->lnode, &me.serv->users);

	if (++Count.total > Count.max_tot)
		Count.max_tot = Count.total;
	Count.totalrestartcount++;

	/* Mark as a network service: FLAGS_SERVICE skips ping-timeout, and
	 * UMODE_SERVICE triggers IsService() for all protection checks. */
	client_p->flags  |= FLAGS_SERVICE;
	client_p->umodes |= UMODE_SERVICE | UMODE_INVISIBLE;

	/* Announce to the local network. */
	introduce_client(&me, client_p, client_p->user, client_p->name, 1);

	ilog(L_MAIN, "pymod: introduced pseudo-client %s (%s)", nick, client_p->id);
	return client_to_capsule(client_p);
}

/*
 * _ircd_exit_pseudo_client(client_cap)
 *
 * Remove a previously introduced pseudo-client.
 */
static PyObject *
_ircd_exit_pseudo_client(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) {
		PyErr_Clear();
		Py_RETURN_FALSE;
	}
	exit_client(c, c, &me, "Service unloaded");
	Py_RETURN_TRUE;
}

/*
 * _ircd_pseudo_client_join(client_cap, channel_name)
 *
 * Make a pseudo-client join a channel.  Creates the channel if needed.
 * Returns True on success, False if the client or channel lookup fails.
 */
static PyObject *
_ircd_pseudo_client_join(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "Os", &cap, &chname)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	bool isnew;
	struct Channel *chptr = get_or_create_channel(c, chname, &isnew);
	if (!chptr) Py_RETURN_FALSE;

	if (find_channel_membership(chptr, c)) Py_RETURN_TRUE;   /* already in */

	add_user_to_channel(chptr, c, 0);
	send_channel_join(chptr, c);

	/* Fire the channel_join hook so Python modules (e.g. m_news auto-voice)
	 * behave the same as for regular IRC client joins. */
	hook_data_channel_activity hook_info;
	hook_info.client = c;
	hook_info.chptr  = chptr;
	hook_info.key    = NULL;
	if (py_channel_join_hook_id < 0)
		py_channel_join_hook_id = register_hook("channel_join");
	call_hook(py_channel_join_hook_id, &hook_info);

	/* Propagate JOIN to linked servers. */
	sendto_server(c, chptr, CAP_TS6, NOCAPS,
	              ":%s JOIN %ld %s +",
	              c->id, (long)chptr->channelts, chptr->chname);
	Py_RETURN_TRUE;
}

/*
 * _ircd_pseudo_client_part(client_cap, channel_name, reason)
 *
 * Make a pseudo-client leave a channel.
 */
static PyObject *
_ircd_pseudo_client_part(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname, *reason;
	if (!PyArg_ParseTuple(args, "Oss", &cap, &chname, &reason)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	struct membership *msptr = find_channel_membership(chptr, c);
	if (!msptr) Py_RETURN_TRUE;  /* not in channel */

	char safe_reason[BUFSIZE];
	op_strlcpy(safe_reason, reason, sizeof(safe_reason));

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
	                     ":%s!%s@%s PART %s :%s",
	                     c->name, c->username, c->host, chname, safe_reason);
	sendto_server(c, chptr, CAP_TS6, NOCAPS,
	              ":%s PART %s :%s", c->id, chname, safe_reason);
	remove_user_from_channel(msptr);
	Py_RETURN_TRUE;
}

/*
 * _ircd_pseudo_client_is_member(client_cap, channel_name)
 *
 * Returns True if the client is currently a member of the named channel,
 * False otherwise (not in channel, channel doesn't exist, bad cap).
 */
static PyObject *
_ircd_pseudo_client_is_member(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "Os", &cap, &chname)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	if (find_channel_membership(chptr, c)) Py_RETURN_TRUE;
	Py_RETURN_FALSE;
}

/*
 * _ircd_channel_set_voice(client_cap, channel_name)
 *
 * Give a pseudo-client +v in the named channel.  Sets the membership flag,
 * recomputes the hot-member table, and broadcasts MODE +v to all local
 * members and linked servers.
 *
 * Returns True on success, False if the client/channel lookup fails or the
 * client is not a member of the channel.
 */
static PyObject *
_ircd_channel_set_voice(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "Os", &cap, &chname)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	struct membership *msptr = find_channel_membership(chptr, c);
	if (!msptr) Py_RETURN_FALSE;

	if (msptr->flags & CHFL_VOICE) Py_RETURN_TRUE;   /* already voiced */

	msptr->flags |= CHFL_VOICE;
	channel_recompute_membership(msptr);

	/* Broadcast MODE +v to local channel members and linked servers. */
	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
	                     ":%s MODE %s +v %s",
	                     me.name, chptr->chname, c->name);
	sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
	              ":%s MODE %s +v %s",
	              me.id, chptr->chname, c->id);
	Py_RETURN_TRUE;
}

/*
 * _ircd_pseudo_client_privmsg(client_cap, target_name, text)
 *
 * Send a PRIVMSG from the pseudo-client to a channel or user.
 * target_name may be a channel name (e.g. "#news") or a nick.
 */
static PyObject *
_ircd_pseudo_client_privmsg(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *target, *text;
	if (!PyArg_ParseTuple(args, "Oss", &cap, &target, &text)) return NULL;

	struct Client *src = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!src) { PyErr_Clear(); Py_RETURN_FALSE; }

	char safe_text[BUFSIZE];
	op_strlcpy(safe_text, text, sizeof(safe_text));

	if (*target == '#' || *target == '&') {
		struct Channel *chptr = find_channel(target);
		if (!chptr) Py_RETURN_FALSE;
		sendto_channel_local(src, ALL_MEMBERS, chptr,
		                     ":%s!%s@%s PRIVMSG %s :%s",
		                     src->name, src->username, src->host, target, safe_text);
	} else {
		struct Client *dst = find_named_client(target);
		if (!dst || !MyClient(dst)) Py_RETURN_FALSE;
		sendto_one(dst, ":%s!%s@%s PRIVMSG %s :%s",
		           src->name, src->username, src->host, target, safe_text);
	}
	Py_RETURN_TRUE;
}

/* =========================================================================
 * Approved write-back
 * =========================================================================
 *
 * Many hooks expose an 'approved' int that controls whether an action is
 * allowed to proceed.  Python code writing data.approved = 0 must reach
 * back into the C hook_data struct; modifying only the Python cache dict
 * is silently ignored by the C dispatch loop.
 *
 * We select the correct struct type by matching the hook name string that
 * py_hook_dispatch() already passes into _make_hookdata().
 */

/* _ircd.hook_data_set_approved(cap, hook_name, value) */
static PyObject *
_ircd_hook_data_set_approved(PyObject *self, PyObject *args)
{
	PyObject   *cap;
	const char *hook_name;
	int         value;
	(void)self;
	if (!PyArg_ParseTuple(args, "Osi", &cap, &hook_name, &value))
		return NULL;

	void *ptr = PyCapsule_GetPointer(cap, "ophion.hookdata*");
	if (!ptr)
		return NULL;  /* PyCapsule_GetPointer already set an exception */

	if (strcmp(hook_name, "privmsg_channel") == 0 ||
	    strcmp(hook_name, "notice_channel")  == 0 ||
	    strcmp(hook_name, "tagmsg_channel")  == 0) {
		((hook_data_privmsg_channel *)ptr)->approved = value;
	} else if (strcmp(hook_name, "privmsg_user") == 0 ||
	           strcmp(hook_name, "notice_user")  == 0) {
		((hook_data_privmsg_user *)ptr)->approved = value;
	} else if (strcmp(hook_name, "doing_whois")        == 0 ||
	           strcmp(hook_name, "doing_whois_global")  == 0 ||
	           strcmp(hook_name, "server_introduced")   == 0 ||
	           strcmp(hook_name, "channel_ban")         == 0 ||
	           strcmp(hook_name, "can_kick")            == 0) {
		((hook_data_client *)ptr)->approved = value;
	} else if (strcmp(hook_name, "channel_modes_set") == 0) {
		((hook_data_channel_approval *)ptr)->approved = value;
	} else {
		PyErr_Format(PyExc_ValueError,
		             "hook '%s' does not have a writable 'approved' field",
		             hook_name);
		return NULL;
	}
	Py_RETURN_NONE;
}

/* =========================================================================
 * kick / invite
 * ====================================================================== */

/*
 * _ircd.kick_from_channel(kicker_cap, target_cap, chname, reason)
 *
 * Kick *target* from the named channel as if *kicker* issued the KICK.
 * kicker_cap may be a client capsule or None (uses &me as kicker).
 * Returns True on success, False if target not in channel or lookup fails.
 */
static PyObject *
_ircd_kick_from_channel(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject   *kicker_cap, *target_cap;
	const char *chname, *reason;
	if (!PyArg_ParseTuple(args, "OOss", &kicker_cap, &target_cap, &chname, &reason))
		return NULL;

	struct Client *kicker = (kicker_cap == Py_None)
	    ? &me : capsule_to_client(kicker_cap);
	struct Client *target = capsule_to_client(target_cap);

	if (!target) { PyErr_SetString(PyExc_ValueError, "invalid target capsule"); return NULL; }
	if (!kicker) { PyErr_SetString(PyExc_ValueError, "invalid kicker capsule"); return NULL; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	struct membership *msptr = find_channel_membership(chptr, target);
	if (!msptr) Py_RETURN_FALSE;  /* not in channel */

	char safe_reason[REASONLEN + 1];
	op_strlcpy(safe_reason, reason, sizeof(safe_reason));

	/* Broadcast KICK to local members. */
	sendto_channel_local(kicker, ALL_MEMBERS, chptr,
	                     ":%s!%s@%s KICK %s %s :%s",
	                     kicker->name, kicker->username, kicker->host,
	                     chname, target->name, safe_reason);

	/* Propagate to linked servers. */
	sendto_server(kicker, chptr, CAP_TS6, NOCAPS,
	              ":%s KICK %s %s :%s",
	              use_id(kicker), chname, use_id(target), safe_reason);

	remove_user_from_channel(msptr);
	Py_RETURN_TRUE;
}

/*
 * _ircd.invite_to_channel(source_cap, target_cap, chname)
 *
 * Record an invitation from *source* to *target* for the named channel
 * and notify the target.  source_cap may be None to send from &me.
 * Returns True if the invite was recorded, False if target already invited.
 */
static PyObject *
_ircd_invite_to_channel(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject   *source_cap, *target_cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "OOs", &source_cap, &target_cap, &chname))
		return NULL;

	struct Client *source = (source_cap == Py_None)
	    ? &me : capsule_to_client(source_cap);
	struct Client *target = capsule_to_client(target_cap);

	if (!source) { PyErr_SetString(PyExc_ValueError, "invalid source capsule"); return NULL; }
	if (!target || !target->user) {
		PyErr_SetString(PyExc_ValueError, "invalid target capsule or non-person target");
		return NULL;
	}
	if (!MyConnect(target)) Py_RETURN_FALSE;  /* can only invite local clients */

	/* Check if already invited (avoid duplicates). */
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, target->user->invited.head) {
		struct Channel *ch = ptr->data;
		if (ch && irccmp(ch->chname, chname) == 0)
			Py_RETURN_FALSE;  /* already invited */
	}

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	/* Record the invite in both lists. */
	op_dlinkAddAlloc(target, &chptr->invites);
	op_dlinkAddAlloc(chptr, &target->user->invited);

	/* Notify the target. */
	sendto_one(target, ":%s!%s@%s INVITE %s :%s",
	           source->name, source->username, source->host,
	           target->name, chname);
	Py_RETURN_TRUE;
}

/* =========================================================================
 * Additional client / channel metadata accessors
 * ====================================================================== */

/* _ircd.client_ts(cap) → int — tsinfo (nick timestamp / signon TS). */
static PyObject *
_ircd_client_ts(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyLong_FromLongLong((long long)c->tsinfo);
}

/* _ircd.client_realhost(cap) → str — hostname before dynamic spoofing. */
static PyObject *
_ircd_client_realhost(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyUnicode_FromString(c->orighost[0] ? c->orighost : c->host);
}

/* _ircd.channel_ts(cap) → int — channel creation timestamp. */
static PyObject *
_ircd_channel_ts(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyLong_FromLongLong((long long)ch->channelts);
}

/* _ircd.channel_topic_info(cap) → str — "setter!user@host" string for topic. */
static PyObject *
_ircd_channel_topic_info(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyUnicode_FromString(ch->topic_info ? ch->topic_info : "");
}

/* _ircd.channel_topic_time(cap) → int — Unix timestamp when topic was set. */
static PyObject *
_ircd_channel_topic_time(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	return PyLong_FromLongLong((long long)ch->topic_time);
}

/* _ircd.channel_local_members(ch_cap) → list of capsules for local members only. */
static PyObject *
_ircd_channel_local_members(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }

	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, ch->locmembers.head) {
		struct membership *ms = ptr->data;
		if (!ms || !ms->client_p) continue;
		PyObject *ccap = client_to_capsule(ms->client_p);
		if (ccap) {
			int rc = PyList_Append(list, ccap);
			Py_DECREF(ccap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* =========================================================================
 * Channel op/deop (for pseudo-client service bots)
 * ====================================================================== */

/*
 * _ircd.channel_set_op(client_cap, chname) → bool
 *
 * Give +o (channel operator) to the client in the named channel.
 * Broadcasts MODE +o and propagates to linked servers.
 */
static PyObject *
_ircd_channel_set_op(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "Os", &cap, &chname)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	struct membership *msptr = find_channel_membership(chptr, c);
	if (!msptr) Py_RETURN_FALSE;

	if (msptr->flags & CHFL_CHANOP) Py_RETURN_TRUE;  /* already op */

	msptr->flags |= CHFL_CHANOP;
	channel_recompute_membership(msptr);

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
	                     ":%s MODE %s +o %s",
	                     me.name, chptr->chname, c->name);
	sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
	              ":%s MODE %s +o %s",
	              me.id, chptr->chname, c->id);
	Py_RETURN_TRUE;
}

/*
 * _ircd.channel_remove_op(client_cap, chname) → bool
 *
 * Remove +o (and +q/+v) from the client in the named channel.
 */
static PyObject *
_ircd_channel_remove_op(PyObject *self, PyObject *args)
{
	(void)self;
	PyObject *cap;
	const char *chname;
	if (!PyArg_ParseTuple(args, "Os", &cap, &chname)) return NULL;

	struct Client *c = PyCapsule_GetPointer(cap, PY_CLIENT_CAPSULE);
	if (!c) { PyErr_Clear(); Py_RETURN_FALSE; }

	struct Channel *chptr = find_channel(chname);
	if (!chptr) Py_RETURN_FALSE;

	struct membership *msptr = find_channel_membership(chptr, c);
	if (!msptr) Py_RETURN_FALSE;

	if (!(msptr->flags & (CHFL_CHANOP | CHFL_OWNER))) Py_RETURN_TRUE;  /* not op */

	/* Build mode string for exactly the flags being removed */
	char modestr[4] = "+";
	int  mlen = 1;

	if (msptr->flags & CHFL_OWNER)  { modestr[mlen++] = 'q'; }
	if (msptr->flags & CHFL_CHANOP) { modestr[mlen++] = 'o'; }
	modestr[0] = '-';
	modestr[mlen] = '\0';

	msptr->flags &= ~(CHFL_CHANOP | CHFL_OWNER);
	channel_recompute_membership(msptr);

	/* Build repeated nick/id params (one copy per flag being removed) */
	char nick_params[NICKLEN * 3 + 8];
	char id_params[IDLEN * 3 + 8];
	nick_params[0] = id_params[0] = '\0';
	for (int i = 1; i < mlen; i++) {
		if (nick_params[0]) op_strlcat(nick_params, " ", sizeof(nick_params));
		op_strlcat(nick_params, c->name, sizeof(nick_params));
		if (id_params[0])   op_strlcat(id_params,  " ", sizeof(id_params));
		op_strlcat(id_params, c->id,   sizeof(id_params));
	}

	sendto_channel_local(NULL, ALL_MEMBERS, chptr,
	                     ":%s MODE %s %s %s",
	                     me.name, chptr->chname, modestr, nick_params);
	sendto_server(NULL, chptr, CAP_TS6, NOCAPS,
	              ":%s MODE %s %s %s",
	              me.id, chptr->chname, modestr, id_params);
	Py_RETURN_TRUE;
}

/* =========================================================================
 * Server-level utilities
 * ====================================================================== */

/* _ircd.uptime() → int — seconds elapsed since server started. */
static PyObject *
_ircd_uptime(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	return PyLong_FromLongLong((long long)(op_current_time() - startup_time));
}

/*
 * _ircd.broadcast_local(text)
 *
 * Send a raw IRC line to every locally connected person.
 */
static PyObject *
_ircd_broadcast_local(PyObject *self, PyObject *args)
{
	const char *text;
	(void)self;
	if (!PyArg_ParseTuple(args, "s", &text))
		return NULL;

	char safe_text[BUFSIZE];
	op_strlcpy(safe_text, text, sizeof(safe_text));

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, lclient_list.head) {
		struct Client *c = ptr->data;
		if (c && IsPerson(c))
			sendto_one(c, "%s", safe_text);
	}
	Py_RETURN_NONE;
}

/* _ircd.all_clients() → list of capsules for every person on the network.
 * Iterates global_client_list and returns persons (IsPerson) only. */
static PyObject *
_ircd_all_clients(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, global_client_list.head) {
		struct Client *c = ptr->data;
		if (!IsPerson(c)) continue;
		PyObject *cap = client_to_capsule(c);
		if (cap) {
			int rc = PyList_Append(list, cap);
			Py_DECREF(cap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* _ircd.local_clients() → list of capsules for locally connected persons. */
static PyObject *
_ircd_local_clients(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, lclient_list.head) {
		struct Client *c = ptr->data;
		if (!IsPerson(c)) continue;
		PyObject *cap = client_to_capsule(c);
		if (cap) {
			int rc = PyList_Append(list, cap);
			Py_DECREF(cap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* _ircd.channel_members(ch_cap) → list of client capsules for all members. */
static PyObject *
_ircd_channel_members(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }

	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, ch->members.head) {
		struct membership *ms = ptr->data;
		if (!ms || !ms->client_p) continue;
		PyObject *ccap = client_to_capsule(ms->client_p);
		if (ccap) {
			int rc = PyList_Append(list, ccap);
			Py_DECREF(ccap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* _ircd.client_is_service(cap) → bool — True if FLAGS_SERVICE is set. */
static PyObject *
_ircd_client_is_service(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	return PyBool_FromLong((c->flags & FLAGS_SERVICE) ? 1 : 0);
}

/* _ircd.client_server_name(cap) → str — name of the server this client is on. */
static PyObject *
_ircd_client_server_name(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	const char *sname = c->servptr ? c->servptr->name : "";
	return PyUnicode_FromString(sname);
}

/* _ircd.client_channels(cap) → list of channel capsules the client is in. */
static PyObject *
_ircd_client_channels(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }

	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	if (!c->user) return list;  /* not a person */

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, c->user->channel.head) {
		struct membership *ms = ptr->data;
		if (!ms || !ms->chptr) continue;
		PyObject *chcap = channel_to_capsule(ms->chptr);
		if (chcap) {
			int rc = PyList_Append(list, chcap);
			Py_DECREF(chcap);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* _ircd.channel_modes(ch_cap) → str — mode string for the channel (e.g. "+nts"). */
static PyObject *
_ircd_channel_modes(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Channel *ch = capsule_to_channel(cap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	/* channel_modes() from channel.h — returns a static buffer string */
	const char *modes = channel_modes(ch, &me);
	return PyUnicode_FromString(modes ? modes : "");
}

/* _ircd.active_timers() → list of active timer name strings. */
static PyObject *
_ircd_active_timers(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	PyObject *list = PyList_New(0);
	if (!list) return NULL;
	for (int i = 0; i < py_timer_count; i++) {
		if (!py_timer_slots[i].active) continue;
		PyObject *nm = PyUnicode_FromString(py_timer_slots[i].name);
		if (nm) {
			int rc = PyList_Append(list, nm);
			Py_DECREF(nm);
			if (rc < 0) { Py_DECREF(list); return NULL; }
		}
	}
	return list;
}

/* _ircd.client_is_ssl(cap) → bool — True if the client connected via TLS. */
static PyObject *
_ircd_client_is_ssl(PyObject *self, PyObject *args)
{
	PyObject *cap; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap)) return NULL;
	struct Client *c = capsule_to_client(cap);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client"); return NULL; }
	/* IsSSL dereferences localClient; only valid for local connections. */
	bool ssl = MyConnect(c) && c->localClient && (c->localClient->localflags & LFLAGS_SSL);
	return PyBool_FromLong(ssl ? 1 : 0);
}

/* _ircd.client_membership_flags(client_cap, channel_cap) → int
 * Returns the CHFL_* membership flags for the client in the channel,
 * or -1 if the client is not a member. */
static PyObject *
_ircd_client_membership_flags(PyObject *self, PyObject *args)
{
	PyObject *ccap, *chcap; (void)self;
	if (!PyArg_ParseTuple(args, "OO", &ccap, &chcap)) return NULL;
	struct Client  *c  = capsule_to_client(ccap);
	struct Channel *ch = capsule_to_channel(chcap);
	if (!c)  { PyErr_SetString(PyExc_ValueError, "invalid client");  return NULL; }
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel"); return NULL; }
	struct membership *ms = find_channel_membership(ch, c);
	if (!ms) return PyLong_FromLong(-1L);
	return PyLong_FromLong((long)(ms->flags & (CHFL_VOICE | CHFL_CHANOP | CHFL_OWNER)));
}

/* -----------------------------------------------------------------------
 * IRCv3 capability introspection
 * ----------------------------------------------------------------------- */

/* _ircd.client_has_cap(client_cap, cap_name) → bool
 * Returns True if the (local) client has negotiated the named IRCv3
 * client capability; False otherwise (including for remote clients). */
static PyObject *
_ircd_client_has_cap(PyObject *self, PyObject *args)
{
	PyObject   *cap_obj; (void)self;
	const char *cap_name;
	if (!PyArg_ParseTuple(args, "Os", &cap_obj, &cap_name)) return NULL;
	struct Client *c = capsule_to_client(cap_obj);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client capsule"); return NULL; }
	if (!MyConnect(c) || !c->localClient) Py_RETURN_FALSE;
	unsigned int bit = capability_get(cli_capindex, cap_name, NULL);
	if (!bit) Py_RETURN_FALSE;
	return PyBool_FromLong(IsCapable(c, bit));
}

/* _ircd.client_cap_list(client_cap) → list[str]
 * Returns the list of IRCv3 capability names the client has negotiated. */
static PyObject *
_ircd_client_cap_list(PyObject *self, PyObject *args)
{
	PyObject *cap_obj; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap_obj)) return NULL;
	struct Client *c = capsule_to_client(cap_obj);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client capsule"); return NULL; }

	PyObject *result = PyList_New(0);
	if (!result) return NULL;

	if (!MyConnect(c) || !c->localClient)
		return result;

	/* capability_index_list() returns space-separated names for the mask.
	 * The returned pointer is a static buffer; parse it immediately. */
	const char *list_str = capability_index_list(cli_capindex, c->localClient->caps);
	if (!list_str || !*list_str)
		return result;

	const char *p = list_str;
	while (*p) {
		const char *end = strchr(p, ' ');
		if (!end) end = p + strlen(p);
		if (end > p) {
			PyObject *s = PyUnicode_FromStringAndSize(p, end - p);
			if (!s) { Py_DECREF(result); return NULL; }
			if (PyList_Append(result, s) < 0) { Py_DECREF(s); Py_DECREF(result); return NULL; }
			Py_DECREF(s);
		}
		p = *end ? end + 1 : end;
	}
	return result;
}

/* -----------------------------------------------------------------------
 * IRCv3 message-ID generation and server-time stamping
 * ----------------------------------------------------------------------- */

/* Monotonic counter for make_msgid() uniqueness within the same µs tick. */
static uint64_t pymod_msgid_seq = 0;

/* _ircd.make_msgid() → str
 * Generate a unique, monotonically-increasing message-ID suitable for
 * the "msgid" IRCv3 tag.  Format: base-62 encoding of a 64-bit value
 * combining microsecond wall-clock time and a per-process sequence number. */
static PyObject *
_ircd_make_msgid(PyObject *self, PyObject *args)
{
	static const char b62[] =
		"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	(void)self; (void)args;

	struct timeval tv;
	op_gettimeofday(&tv, NULL);
	uint64_t ts  = (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
	uint64_t seq = ++pymod_msgid_seq;

	/* Mix time and sequence: top 40 bits from µs timestamp, bottom 24 from seq. */
	uint64_t val = (ts << 24) | (seq & 0xFFFFFFULL);

	char buf[14];  /* ceil(64 / log2(62)) ≈ 11 + NUL */
	char *p = buf + sizeof(buf) - 1;
	*p = '\0';
	do {
		*--p = b62[val % 62];
		val  /= 62;
	} while (val && p > buf);

	return PyUnicode_FromString(p);
}

/* _ircd.server_time_now() → str
 * Return the current wall-clock time as an ISO 8601 UTC timestamp string
 * in the format "YYYY-MM-DDTHH:MM:SS.mmmZ" (millisecond resolution),
 * matching the format produced by the cap_server_time module. */
static PyObject *
_ircd_server_time_now(PyObject *self, PyObject *args)
{
	(void)self; (void)args;
	char buf[64];
	struct timeval tv;
	struct tm tm_buf;

	if (op_gettimeofday(&tv, NULL))
		Py_RETURN_NONE;
	if (strftime(buf, sizeof(buf) - 8, "%Y-%m-%dT%H:%M:%S.",
	             gmtime_r(&tv.tv_sec, &tm_buf)) == 0)
		Py_RETURN_NONE;
	snprintf(buf + strlen(buf), 8, "%03dZ", (int)(tv.tv_usec / 1000));
	return PyUnicode_FromString(buf);
}

/* -----------------------------------------------------------------------
 * Client away-status accessors
 * ----------------------------------------------------------------------- */

/* _ircd.client_away(client_cap) → str | None
 * Returns the client's away message, or None if the client is not away. */
static PyObject *
_ircd_client_away(PyObject *self, PyObject *args)
{
	PyObject *cap_obj; (void)self;
	if (!PyArg_ParseTuple(args, "O", &cap_obj)) return NULL;
	struct Client *c = capsule_to_client(cap_obj);
	if (!c) { PyErr_SetString(PyExc_ValueError, "invalid client capsule"); return NULL; }
	if (!c->user || !c->user->away) Py_RETURN_NONE;
	return PyUnicode_FromString(c->user->away);
}

/* -----------------------------------------------------------------------
 * Targeted channel broadcast with capability filter
 * ----------------------------------------------------------------------- */

/* _ircd.sendto_channel_cap(channel_cap, cap_name, text)
 * Send text to local channel members that have negotiated cap_name.
 * Members lacking the capability are silently skipped. */
static PyObject *
_ircd_sendto_channel_cap(PyObject *self, PyObject *args)
{
	PyObject   *chcap; (void)self;
	const char *cap_name, *text;
	if (!PyArg_ParseTuple(args, "Oss", &chcap, &cap_name, &text)) return NULL;
	struct Channel *ch = capsule_to_channel(chcap);
	if (!ch) { PyErr_SetString(PyExc_ValueError, "invalid channel capsule"); return NULL; }

	unsigned int cap_bit = capability_get(cli_capindex, cap_name, NULL);
	/*
	 * If cap_bit is 0 the capability is not registered on this server,
	 * meaning no client can have negotiated it.  Return immediately so we
	 * don't accidentally broadcast to every local member (which is what the
	 * naive "if (cap_bit && !IsCapable(mc, cap_bit)) continue" would do
	 * when cap_bit evaluates to zero).
	 */
	if (!cap_bit)
		Py_RETURN_NONE;

	char safe_text[BUFSIZE];
	op_strlcpy(safe_text, text, sizeof(safe_text));

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, ch->members.head) {
		struct membership *ms = ptr->data;
		if (!ms || !ms->client_p) continue;
		struct Client     *mc = ms->client_p;
		if (!MyConnect(mc)) continue;
		if (!IsCapable(mc, cap_bit)) continue;
		sendto_one(mc, "%s", safe_text);
	}
	Py_RETURN_NONE;
}

static PyMethodDef ircd_methods[] = {
	{ "sendto_one",                   _ircd_sendto_one,                   METH_VARARGS, NULL },
	{ "sendto_channel_local",         _ircd_sendto_channel_local,         METH_VARARGS, NULL },
	{ "find_client",                  _ircd_find_client,                  METH_VARARGS, NULL },
	{ "find_named_client",            _ircd_find_named_client,            METH_VARARGS, NULL },
	{ "find_channel",                 _ircd_find_channel,                 METH_VARARGS, NULL },
	{ "me_name",                      _ircd_me_name,                      METH_NOARGS,  NULL },
	{ "me_id",                        _ircd_me_id,                        METH_NOARGS,  NULL },
	{ "ilog",                         _ircd_ilog,                         METH_VARARGS, NULL },
	{ "snote",                        _ircd_snote,                        METH_VARARGS, NULL },
	{ "client_name",                  _ircd_client_name,                  METH_VARARGS, NULL },
	{ "client_host",                  _ircd_client_host,                  METH_VARARGS, NULL },
	{ "client_sockhost",              _ircd_client_sockhost,              METH_VARARGS, NULL },
	{ "client_info",                  _ircd_client_info,                  METH_VARARGS, NULL },
	{ "client_id",                    _ircd_client_id,                    METH_VARARGS, NULL },
	{ "client_username",              _ircd_client_username,              METH_VARARGS, NULL },
	{ "client_suser",                 _ircd_client_suser,                 METH_VARARGS, NULL },
	{ "client_is_oper",               _ircd_client_is_oper,               METH_VARARGS, NULL },
	{ "client_is_server",             _ircd_client_is_server,             METH_VARARGS, NULL },
	{ "client_is_person",             _ircd_client_is_person,             METH_VARARGS, NULL },
	{ "client_is_myconnect",          _ircd_client_is_myconnect,          METH_VARARGS, NULL },
	{ "channel_name",                 _ircd_channel_name,                 METH_VARARGS, NULL },
	{ "channel_topic",                _ircd_channel_topic,                METH_VARARGS, NULL },
	{ "channel_member_count",         _ircd_channel_member_count,         METH_VARARGS, NULL },
	{ "all_channels",                 _ircd_all_channels,                 METH_NOARGS,  NULL },
	{ "hook_data_generic",            _ircd_hook_data_generic,            METH_VARARGS, NULL },
	{ "hook_data_client",             _ircd_hook_data_client,             METH_VARARGS, NULL },
	{ "hook_data_channel_activity",   _ircd_hook_data_channel_activity,   METH_VARARGS, NULL },
	{ "hook_data_privmsg_channel",    _ircd_hook_data_privmsg_channel,    METH_VARARGS, NULL },
	{ "hook_data_privmsg_user",       _ircd_hook_data_privmsg_user,       METH_VARARGS, NULL },
	{ "hook_data_account_login",      _ircd_hook_data_account_login,      METH_VARARGS, NULL },
	{ "hook_data_client_exit",        _ircd_hook_data_client_exit,        METH_VARARGS, NULL },
	{ "hook_data_umode_changed",      _ircd_hook_data_umode_changed,      METH_VARARGS, NULL },
	{ "hook_data_channel_approval",   _ircd_hook_data_channel_approval,   METH_VARARGS, NULL },
	{ "hook_data_client_quit",        _ircd_hook_data_client_quit,        METH_VARARGS, NULL },
	/* Timer scheduler */
	{ "schedule",                     _ircd_schedule,                     METH_VARARGS, NULL },
	{ "schedule_once",                _ircd_schedule_once,                METH_VARARGS, NULL },
	{ "cancel_timer",                 _ircd_cancel_timer,                 METH_VARARGS, NULL },
	/* Mutable client API */
	{ "client_set_suser",             _ircd_client_set_suser,             METH_VARARGS, NULL },
	{ "client_set_vhost",             _ircd_client_set_vhost,             METH_VARARGS, NULL },
	{ "client_disconnect",            _ircd_client_disconnect,            METH_VARARGS, NULL },
	/* Mutable channel API */
	{ "channel_set_topic",            _ircd_channel_set_topic,            METH_VARARGS, NULL },
	/* Pseudo-client API */
	{ "make_pseudo_client",           _ircd_make_pseudo_client,           METH_VARARGS, NULL },
	{ "exit_pseudo_client",           _ircd_exit_pseudo_client,           METH_VARARGS, NULL },
	{ "pseudo_client_join",           _ircd_pseudo_client_join,           METH_VARARGS, NULL },
	{ "pseudo_client_part",           _ircd_pseudo_client_part,           METH_VARARGS, NULL },
	{ "pseudo_client_privmsg",        _ircd_pseudo_client_privmsg,        METH_VARARGS, NULL },
	{ "pseudo_client_is_member",      _ircd_pseudo_client_is_member,      METH_VARARGS, NULL },
	{ "channel_set_voice",            _ircd_channel_set_voice,            METH_VARARGS, NULL },
	/* Network enumeration */
	{ "all_clients",                  _ircd_all_clients,                  METH_NOARGS,  NULL },
	{ "local_clients",                _ircd_local_clients,                METH_NOARGS,  NULL },
	{ "channel_members",              _ircd_channel_members,              METH_VARARGS, NULL },
	{ "channel_local_members",        _ircd_channel_local_members,        METH_VARARGS, NULL },
	/* Additional client attributes */
	{ "client_is_service",            _ircd_client_is_service,            METH_VARARGS, NULL },
	{ "client_server_name",           _ircd_client_server_name,           METH_VARARGS, NULL },
	{ "client_channels",              _ircd_client_channels,              METH_VARARGS, NULL },
	{ "client_is_ssl",                _ircd_client_is_ssl,                METH_VARARGS, NULL },
	{ "client_membership_flags",      _ircd_client_membership_flags,      METH_VARARGS, NULL },
	{ "client_ts",                    _ircd_client_ts,                    METH_VARARGS, NULL },
	{ "client_realhost",              _ircd_client_realhost,              METH_VARARGS, NULL },
	/* Additional channel attributes */
	{ "channel_modes",                _ircd_channel_modes,                METH_VARARGS, NULL },
	{ "channel_ts",                   _ircd_channel_ts,                   METH_VARARGS, NULL },
	{ "channel_topic_info",           _ircd_channel_topic_info,           METH_VARARGS, NULL },
	{ "channel_topic_time",           _ircd_channel_topic_time,           METH_VARARGS, NULL },
	/* Channel privilege manipulation */
	{ "channel_set_op",               _ircd_channel_set_op,               METH_VARARGS, NULL },
	{ "channel_remove_op",            _ircd_channel_remove_op,            METH_VARARGS, NULL },
	/* Kick / invite */
	{ "kick_from_channel",            _ircd_kick_from_channel,            METH_VARARGS, NULL },
	{ "invite_to_channel",            _ircd_invite_to_channel,            METH_VARARGS, NULL },
	/* Hook data write-back */
	{ "hook_data_set_approved",       _ircd_hook_data_set_approved,       METH_VARARGS, NULL },
	/* Server utilities */
	{ "uptime",                       _ircd_uptime,                       METH_NOARGS,  NULL },
	{ "broadcast_local",              _ircd_broadcast_local,              METH_VARARGS, NULL },
	/* Timer introspection */
	{ "active_timers",                _ircd_active_timers,                METH_NOARGS,  NULL },
	/* IRCv3 capability introspection */
	{ "client_has_cap",               _ircd_client_has_cap,               METH_VARARGS, NULL },
	{ "client_cap_list",              _ircd_client_cap_list,              METH_VARARGS, NULL },
	/* IRCv3 message-ID and server-time helpers */
	{ "make_msgid",                   _ircd_make_msgid,                   METH_NOARGS,  NULL },
	{ "server_time_now",              _ircd_server_time_now,              METH_NOARGS,  NULL },
	/* Client away-status */
	{ "client_away",                  _ircd_client_away,                  METH_VARARGS, NULL },
	/* Capability-filtered channel broadcast */
	{ "sendto_channel_cap",           _ircd_sendto_channel_cap,           METH_VARARGS, NULL },
	{ NULL, NULL, 0, NULL }
};

static struct PyModuleDef ircd_module_def = {
	PyModuleDef_HEAD_INIT,
	"_ophion_ircd",
	"Ophion IRC server internal API",
	-1,
	ircd_methods,
	NULL,   /* m_slots  — NULL = single-phase initialisation */
	NULL,   /* m_traverse */
	NULL,   /* m_clear */
	NULL,   /* m_free */
};

static PyObject *
PyInit_ophion_ircd(void)
{
	PyObject *m = PyModule_Create(&ircd_module_def);
	if (m == NULL)
		return NULL;

	/* Log-file destination constants */
	PyModule_AddIntConstant(m, "L_MAIN",   L_MAIN);
	PyModule_AddIntConstant(m, "L_SERVER", L_SERVER);

	/* Membership flag constants (returned by client_membership_flags) */
	PyModule_AddIntConstant(m, "CHFL_VOICE",   CHFL_VOICE);
	PyModule_AddIntConstant(m, "CHFL_CHANOP",  CHFL_CHANOP);
	PyModule_AddIntConstant(m, "CHFL_OWNER",   CHFL_OWNER);

	return m;
}

/* =========================================================================
 * Command dispatch
 * ====================================================================== */

static void
py_cmd_dispatch(int handler_type,
                struct MsgBuf *msgbuf_p, struct Client *client_p,
                struct Client *source_p, int parc, const char *parv[])
{
	if (py_cmd_table == NULL || msgbuf_p == NULL || msgbuf_p->cmd == NULL)
		return;

	const char *cmdname = msgbuf_p->cmd;

	if (!py_dispatch_enter("command", cmdname))
		return;

	/* Build uppercase command name for table lookup. */
	char ucmd[64];
	op_strlcpy(ucmd, cmdname, sizeof ucmd);
	for (char *p = ucmd; *p; p++)
		*p = (char)toupper((unsigned char)*p);

	/* Build the lookup key (ucmd_str, handler_type_int). */
	PyObject *py_ucmd  = PyUnicode_FromString(ucmd);
	PyObject *py_htype = PyLong_FromLong(handler_type);
	PyObject *key      = (py_ucmd && py_htype)
	                     ? PyTuple_Pack(2, py_ucmd, py_htype) : NULL;
	Py_XDECREF(py_ucmd);
	Py_XDECREF(py_htype);
	if (key == NULL) {
		py_log_exception("py_cmd_dispatch key build");
		Py_LeaveRecursiveCall();
		return;
	}

	/*
	 * PyDict_GetItemWithError distinguishes "key not found" (returns NULL,
	 * no exception) from a real error (returns NULL, exception set), unlike
	 * the deprecated PyDict_GetItem which swallows errors silently.
	 * The returned reference is borrowed; we INCREF immediately below.
	 */
	PyObject *handler = PyDict_GetItemWithError(py_cmd_table, key);
	Py_DECREF(key);
	if (handler == NULL) {
		if (PyErr_Occurred())
			py_log_exception("py_cmd_dispatch table lookup");
		Py_LeaveRecursiveCall();
		return;
	}

	/*
	 * Own the handler callable for the duration of the call.
	 * A handler that calls _ircd.unload_module() for its own module causes
	 * pymod_unload() → PyDict_DelItem(py_cmd_table, ...) mid-dispatch,
	 * dropping the callable's only reference to zero and freeing it while
	 * it is still on the C call stack.  This INCREF prevents that.
	 */
	Py_INCREF(handler);

	/*
	 * Build parv list.  IRC parameters are arbitrary 8-bit byte strings;
	 * fall back to Latin-1 decoding (lossless for all byte values) when
	 * UTF-8 decoding fails so Python always receives a valid str object.
	 */
	PyObject *py_parv = PyList_New(parc);
	if (py_parv == NULL) {
		py_log_exception("py_cmd_dispatch parv alloc");
		Py_DECREF(handler);
		Py_LeaveRecursiveCall();
		return;
	}
	for (int i = 0; i < parc; i++) {
		const char *pv = parv[i] ? parv[i] : "";
		PyObject *s = PyUnicode_FromString(pv);
		if (s == NULL) {
			PyErr_Clear();
			s = PyUnicode_DecodeLatin1(pv, (Py_ssize_t)strlen(pv), NULL);
		}
		if (s == NULL) {
			py_log_exception("py_cmd_dispatch parv item");
			Py_DECREF(py_parv);
			Py_DECREF(handler);
			Py_LeaveRecursiveCall();
			return;
		}
		PyList_SET_ITEM(py_parv, i, s);
	}

	/* Wrap client pointers as capsules (PyCapsule_New can return NULL on OOM). */
	PyObject *py_client = client_to_capsule(client_p);
	if (py_client == NULL) {
		py_log_exception("py_cmd_dispatch client capsule");
		Py_DECREF(handler);
		Py_DECREF(py_parv);
		Py_LeaveRecursiveCall();
		return;
	}
	PyObject *py_source = client_to_capsule(source_p);
	if (py_source == NULL) {
		py_log_exception("py_cmd_dispatch source capsule");
		Py_DECREF(handler);
		Py_DECREF(py_client);
		Py_DECREF(py_parv);
		Py_LeaveRecursiveCall();
		return;
	}

	py_dispatch_depth++;
	PyObject *result = PyObject_CallFunction(handler, "OOiO",
	                                         py_client, py_source,
	                                         parc, py_parv);
	py_dispatch_depth--;

	if (result == NULL)
		py_log_exception("IRC command handler");

	Py_XDECREF(result);
	Py_DECREF(handler);
	Py_DECREF(py_client);
	Py_DECREF(py_source);
	Py_DECREF(py_parv);
	Py_LeaveRecursiveCall();
}

/* Six trampolines — one per HandlerType */
static void py_tramp_unreg(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(UNREGISTERED_HANDLER, m, c, s, n, v); }
static void py_tramp_client(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(CLIENT_HANDLER, m, c, s, n, v); }
static void py_tramp_rclient(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(RCLIENT_HANDLER, m, c, s, n, v); }
static void py_tramp_server(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(SERVER_HANDLER, m, c, s, n, v); }
static void py_tramp_encap(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(ENCAP_HANDLER, m, c, s, n, v); }
static void py_tramp_oper(struct MsgBuf *m, struct Client *c, struct Client *s, int n, const char *v[])
{ py_cmd_dispatch(OPER_HANDLER, m, c, s, n, v); }

static MessageHandler py_cmd_trampolines[LAST_HANDLER_TYPE] = {
	py_tramp_unreg,
	py_tramp_client,
	py_tramp_rclient,
	py_tramp_server,
	py_tramp_encap,
	py_tramp_oper,
};

/* =========================================================================
 * Hook dispatch
 * ====================================================================== */

static void
py_hook_dispatch(int slot, void *data)
{
	if (slot < 0 || slot >= py_hook_count)
		return;

	/* Alias for readability. */
	struct {
		char     name[64];
		int      hook_id;
		PyObject *handlers;
		bool     active;
		bool     dispatching;
	} *reg = (void *)&py_hook_registry[slot];

	/*
	 * Per-hook reentrancy guard: a handler for hook A that calls an IRC
	 * function re-firing hook A would recurse infinitely without this.
	 * This is distinct from the global depth guard below, which catches
	 * cross-hook chains (A→B→C→…).
	 */
	if (reg->dispatching) {
		ilog(L_MAIN, "pymod: dropping re-entrant call to hook '%s'",
		     reg->name);
		return;
	}

	/* Fast path: nothing registered or handler list is empty. */
	if (reg->handlers == NULL || PyList_GET_SIZE(reg->handlers) == 0)
		return;

	/* Unified safety gate: shutdown check, depth limit, recursion budget. */
	if (!py_dispatch_enter("hook", reg->name))
		return;

	/* Wrap raw data pointer as an opaque capsule. */
	PyObject *data_cap = PyCapsule_New(data, "ophion.hookdata*", NULL);
	if (data_cap == NULL) {
		py_log_exception("py_hook_dispatch capsule");
		Py_LeaveRecursiveCall();
		return;
	}

	/*
	 * Lazily resolve ophion._make_hookdata the first time a hook fires.
	 * Wraps the raw capsule in a HookData proxy so Python handlers can
	 * access named fields (data.client, data.text, etc.).
	 */
	if (py_make_hookdata_fn == NULL) {
		PyObject *sys_modules = PyImport_GetModuleDict();
		PyObject *ophion_mod  = sys_modules
		    ? PyDict_GetItemString(sys_modules, "ophion") : NULL;
		if (ophion_mod != NULL) {
			py_make_hookdata_fn =
			    PyObject_GetAttrString(ophion_mod, "_make_hookdata");
			if (py_make_hookdata_fn == NULL)
				PyErr_Clear();
		}
	}

	/* Build the HookData argument passed to each handler callable. */
	PyObject *hookdata;
	if (py_make_hookdata_fn != NULL) {
		PyObject *name_str = PyUnicode_FromString(reg->name);
		if (name_str == NULL) {
			/*
			 * OOM building the hook name string.  Fall back to
			 * passing the raw capsule rather than aborting — the
			 * handlers will receive a PyCapsule instead of a
			 * HookData but will not crash the server.
			 */
			PyErr_Clear();
			hookdata = data_cap;
			Py_INCREF(hookdata);
		} else {
			hookdata = PyObject_CallFunction(py_make_hookdata_fn,
			                                 "OO", data_cap, name_str);
			Py_DECREF(name_str);
			if (hookdata == NULL) {
				py_log_exception("py_hook_dispatch make_hookdata");
				Py_DECREF(data_cap);
				Py_LeaveRecursiveCall();
				return;
			}
		}
	} else {
		/* ophion package not yet imported — pass raw capsule as fallback. */
		hookdata = data_cap;
		Py_INCREF(hookdata);
	}

	/*
	 * Snapshot the handler list before iterating.
	 *
	 * A handler may call an IRC function that triggers pymod_unload() on
	 * the module owning some entries in this list.  pymod_unload() calls
	 * PyList_SetSlice() to remove those items in place; iterating the live
	 * list with a pre-captured length would then read past the new end into
	 * freed memory.  A shallow copy (PyList_GetSlice) gives a stable,
	 * refcounted snapshot: the slice INCREF's each callable, so an unload
	 * that DECREF's and removes the original does not free it while we hold
	 * our snapshot reference.
	 */
	PyObject *snapshot = PyList_GetSlice(reg->handlers, 0,
	                                     PyList_GET_SIZE(reg->handlers));
	if (snapshot == NULL) {
		py_log_exception("py_hook_dispatch snapshot");
		Py_DECREF(hookdata);
		Py_DECREF(data_cap);
		Py_LeaveRecursiveCall();
		return;
	}

	reg->dispatching = true;
	py_dispatch_depth++;

	Py_ssize_t n = PyList_GET_SIZE(snapshot);
	for (Py_ssize_t i = 0; i < n; i++) {
		PyObject *fn     = PyList_GET_ITEM(snapshot, i); /* borrowed from snapshot */
		PyObject *result = PyObject_CallOneArg(fn, hookdata);
		if (result == NULL)
			py_log_exception("IRC hook handler");
		Py_XDECREF(result);
	}

	py_dispatch_depth--;
	reg->dispatching = false;

	Py_DECREF(snapshot);
	Py_DECREF(hookdata);
	Py_DECREF(data_cap);
	Py_LeaveRecursiveCall();
}

/* =========================================================================
 * Module load / unload
 * ====================================================================== */

/*
 * get_or_create_hook_slot — find or allocate a hook slot for name.
 *
 * When creating a new slot the trampoline is registered at the given
 * priority.  If the slot already exists (another module registered the
 * same hook earlier) the priority is ignored — the trampoline is already
 * in the hook chain at whatever priority the first registrant requested.
 *
 * Returns the slot index, or -1 if the pool is exhausted.
 */
static int
get_or_create_hook_slot(const char *name, enum hook_priority prio)
{
	for (int i = 0; i < py_hook_count; i++) {
		if (strcmp(py_hook_registry[i].name, name) == 0)
			return i;
	}
	if (py_hook_count >= PY_MAX_HOOK_NAMES) {
		ilog(L_MAIN, "pymod: hook slot pool exhausted (max %d distinct hook names)",
		     PY_MAX_HOOK_NAMES);
		return -1;
	}
	int slot = py_hook_count++;
	op_strlcpy(py_hook_registry[slot].name, name,
	           sizeof py_hook_registry[slot].name);
	py_hook_registry[slot].hook_id  = register_hook(name);
	py_hook_registry[slot].handlers = PyList_New(0);
	if (py_hook_registry[slot].handlers == NULL) {
		ilog(L_MAIN, "pymod: failed to allocate hook handler list for '%s'", name);
		py_hook_count--;
		return -1;
	}
	py_hook_registry[slot].active   = true;
	add_hook_prio(name, py_hook_trampolines[slot], prio);
	return slot;
}

/*
 * Process the _ophion_commands dict collected by the decorator machinery in
 * ophion/__init__.py.  Structure:
 *   { 'CMD': { 'user': (callable, min_params), 'oper': (callable, min_params), ... } }
 */
static bool
register_commands_from_module(PyObject *py_module, struct pymod_state *state)
{
	PyObject *cmds = PyObject_GetAttrString(py_module, "_ophion_commands");
	if (cmds == NULL) {
		PyErr_Clear();
		return true; /* No commands defined — that's fine */
	}
	if (!PyDict_Check(cmds)) {
		Py_DECREF(cmds);
		return true;
	}

	/* Mapping from handler-type name string → HandlerType enum value */
	static const struct { const char *name; int type; } htype_map[] = {
		{ "unregistered", UNREGISTERED_HANDLER },
		{ "user",         CLIENT_HANDLER        },
		{ "rclient",      RCLIENT_HANDLER       },
		{ "server",       SERVER_HANDLER        },
		{ "encap",        ENCAP_HANDLER         },
		{ "oper",         OPER_HANDLER          },
		{ NULL, 0 }
	};

	/* Allocate a single struct Message per command name */
	Py_ssize_t num_cmds = PyDict_Size(cmds);
	if (num_cmds <= 0) { Py_DECREF(cmds); return true; } /* 0 = empty, -1 = error */

	struct Message **msgs = op_malloc((num_cmds + 1) * sizeof(*msgs));
	int msg_idx = 0;

	PyObject *cmd_name_obj, *handler_dict;
	Py_ssize_t pos = 0;

	while (PyDict_Next(cmds, &pos, &cmd_name_obj, &handler_dict)) {
		const char *cmd_name = PyUnicode_AsUTF8(cmd_name_obj);
		if (!cmd_name || !PyDict_Check(handler_dict)) {
			PyErr_Clear();
			continue;
		}

		struct Message *msg = op_malloc(sizeof(*msg));
		/* cmd is a persistent uppercase string — copy from Python */
		char *cname = op_strdup(cmd_name);
		for (char *p = cname; *p; p++)
			*p = (char)toupper((unsigned char)*p);
		msg->cmd = cname;

		/* Default all slots to m_ignore */
		for (int h = 0; h < LAST_HANDLER_TYPE; h++) {
			msg->handlers[h].handler   = m_ignore;
			msg->handlers[h].min_para  = 0;
		}

		/* Fill in slots from the Python dict */
		PyObject *slot_name_obj, *slot_tuple;
		Py_ssize_t spos = 0;
		while (PyDict_Next(handler_dict, &spos, &slot_name_obj, &slot_tuple)) {
			const char *slot_name = PyUnicode_AsUTF8(slot_name_obj);
			if (!slot_name) continue;

			int handler_type = -1;
			for (int k = 0; htype_map[k].name; k++) {
				if (strcmp(htype_map[k].name, slot_name) == 0) {
					handler_type = htype_map[k].type;
					break;
				}
			}
			if (handler_type < 0) continue;

			/* slot_tuple = (callable, min_params) */
			PyObject *callable  = PyTuple_GetItem(slot_tuple, 0);
			PyObject *py_minp   = PyTuple_GetItem(slot_tuple, 1);
			if (!callable || !py_minp) { PyErr_Clear(); continue; }

			long min_params = PyLong_AsLong(py_minp);
			/* PyLong_AsLong() sets a TypeError and returns -1 when
			 * py_minp is not an integer.  Clear the exception so it
			 * does not leak into the subsequent PyDict_SetItem calls
			 * and silently cause them to fail. */
			if (PyErr_Occurred()) {
				PyErr_Clear();
				min_params = 0;
			} else if (min_params < 0) {
				min_params = 0;
			}

			/* Store in global dispatch table */
			PyObject *py_cname  = PyUnicode_FromString(cname);
			PyObject *py_htype  = PyLong_FromLong(handler_type);
			PyObject *key       = PyTuple_Pack(2, py_cname, py_htype);
			Py_XDECREF(py_cname);
			Py_XDECREF(py_htype);
			if (key) {
				if (PyDict_SetItem(py_cmd_table, key, callable) < 0)
					py_log_exception("register_commands_from_module dict insert");
				Py_DECREF(key);
			}

			msg->handlers[handler_type].handler  = py_cmd_trampolines[handler_type];
			msg->handlers[handler_type].min_para = (size_t)min_params;

			/* Track for cleanup — reuse the same key objects */
			PyObject *py_cname2 = PyUnicode_FromString(cname);
			PyObject *py_htype2 = PyLong_FromLong(handler_type);
			PyObject *reg_entry = PyTuple_Pack(2, py_cname2, py_htype2);
			Py_XDECREF(py_cname2);
			Py_XDECREF(py_htype2);
			if (reg_entry) {
				if (PyList_Append(state->registered_cmds, reg_entry) < 0)
					PyErr_Clear();
				Py_DECREF(reg_entry);
			}
		}

		mod_add_cmd(msg);
		msgs[msg_idx++] = msg;
	}

	state->cmd_msgs   = msgs;
	state->n_cmd_msgs = msg_idx;

	Py_DECREF(cmds);
	return true;
}

/*
 * Process the _ophion_hooks list collected by the decorator machinery.
 * Structure: [ (hook_name_str, callable, priority_str), ... ]
 */
/*
 * Priority name → enum hook_priority mapping.
 * Must match the strings accepted by the @ophion.hook() priority parameter.
 */
static const struct {
	const char          *name;
	enum hook_priority   prio;
} py_hook_prio_map[] = {
	{ "lowest",  HOOK_LOWEST  },
	{ "low",     HOOK_LOW     },
	{ "normal",  HOOK_NORMAL  },
	{ "high",    HOOK_HIGH    },
	{ "highest", HOOK_HIGHEST },
	{ "monitor", HOOK_MONITOR },
	{ NULL,      HOOK_NORMAL  },  /* sentinel / default */
};

static bool
register_hooks_from_module(PyObject *py_module, struct pymod_state *state)
{
	PyObject *hooks = PyObject_GetAttrString(py_module, "_ophion_hooks");
	if (hooks == NULL) {
		PyErr_Clear();
		return true;
	}
	if (!PyList_Check(hooks)) {
		Py_DECREF(hooks);
		return true;
	}

	Py_ssize_t n = PyList_GET_SIZE(hooks);
	for (Py_ssize_t i = 0; i < n; i++) {
		PyObject *entry = PyList_GET_ITEM(hooks, i);
		if (!PyTuple_Check(entry) || PyTuple_GET_SIZE(entry) < 2)
			continue;

		PyObject *name_obj = PyTuple_GET_ITEM(entry, 0);
		PyObject *callable = PyTuple_GET_ITEM(entry, 1);

		const char *hook_name = PyUnicode_AsUTF8(name_obj);
		if (!hook_name || !PyCallable_Check(callable)) {
			/* PyUnicode_AsUTF8 sets an exception on failure; clear
			 * it so it does not leak into subsequent loop iterations. */
			PyErr_Clear();
			continue;
		}

		/* Optional third element is the priority string. */
		enum hook_priority prio = HOOK_NORMAL;
		if (PyTuple_GET_SIZE(entry) >= 3) {
			PyObject *prio_obj = PyTuple_GET_ITEM(entry, 2);
			const char *pname  = PyUnicode_Check(prio_obj)
			                     ? PyUnicode_AsUTF8(prio_obj) : NULL;
			if (pname) {
				for (int k = 0; py_hook_prio_map[k].name; k++) {
					if (strcmp(py_hook_prio_map[k].name, pname) == 0) {
						prio = py_hook_prio_map[k].prio;
						break;
					}
				}
			}
		}

		int slot = get_or_create_hook_slot(hook_name, prio);
		if (slot < 0) continue;

		if (PyList_Append(py_hook_registry[slot].handlers, callable) < 0) {
			/* OOM — skip tracking this handler; the exception must
			 * be cleared so it does not leak into subsequent loop
			 * iterations or back to the Python interpreter. */
			PyErr_Clear();
			continue;
		}

		/* Track (slot, callable) so unload can remove only this
		 * module's handlers without disturbing other modules. */
		PyObject *py_slot   = PyLong_FromLong(slot);
		PyObject *hook_entry = py_slot ? PyTuple_Pack(2, py_slot, callable) : NULL;
		Py_XDECREF(py_slot);
		if (hook_entry) {
			if (PyList_Append(state->registered_hooks, hook_entry) < 0)
				PyErr_Clear();
			Py_DECREF(hook_entry);
		}
	}

	Py_DECREF(hooks);
	return true;
}

/*
 * register_timers_from_module — read _ophion_timers from py_module and
 * register each entry with the ircd event system.
 *
 * _ophion_timers is a list of (name, callable, interval, once) tuples
 * populated by the @ophion.timer decorator and ophion.schedule() /
 * ophion.schedule_once() calls made during module initialisation.
 *
 * For timers scheduled imperatively from modinit() or command handlers,
 * the Python ophion.schedule() function calls _ircd.schedule() directly
 * (immediate C-level registration) and also appends the timer name to
 * _ophion_timers so that pymod_unload can cancel them.  This function
 * therefore processes only decorator-registered timers; imperative timers
 * are already in the C registry but their names still need to be tracked
 * in state->registered_timers for cleanup.
 */
static void
register_timers_from_module(PyObject *py_module, struct pymod_state *state)
{
	PyObject *timers = PyObject_GetAttrString(py_module, "_ophion_timers");
	if (timers == NULL) {
		PyErr_Clear();
		return;
	}
	if (!PyList_Check(timers)) {
		Py_DECREF(timers);
		return;
	}

	Py_ssize_t n = PyList_GET_SIZE(timers);
	for (Py_ssize_t i = 0; i < n; i++) {
		PyObject *entry = PyList_GET_ITEM(timers, i);
		/* entry = (name_str, callable, interval_int, once_bool) */
		if (!PyTuple_Check(entry) || PyTuple_GET_SIZE(entry) < 4)
			continue;

		PyObject *name_obj  = PyTuple_GET_ITEM(entry, 0);
		PyObject *callable  = PyTuple_GET_ITEM(entry, 1);
		PyObject *intv_obj  = PyTuple_GET_ITEM(entry, 2);
		PyObject *once_obj  = PyTuple_GET_ITEM(entry, 3);

		const char *name = PyUnicode_AsUTF8(name_obj);
		long interval    = PyLong_AsLong(intv_obj);
		int  once        = PyObject_IsTrue(once_obj);

		if (!name || !PyCallable_Check(callable) ||
		    interval < 1 || interval > PY_TIMER_INTERVAL_MAX ||
		    once < 0)
		{
			PyErr_Clear();
			continue;
		}

		char safe_name[64];
		op_strlcpy(safe_name, name, sizeof(safe_name));

		struct py_timer_slot *slot = py_timer_find_or_alloc(safe_name);
		if (slot == NULL) {
			ilog(L_MAIN, "pymod: timer pool exhausted, "
			             "cannot register timer '%s'", safe_name);
			continue;
		}

		/* Cancel if replacing an existing timer with this name */
		if (slot->active && slot->ev != NULL) {
			op_event_delete(slot->ev);
			slot->ev = NULL;
		}
		Py_XDECREF(slot->callable);

		op_strlcpy(slot->name, safe_name, sizeof(slot->name));
		Py_INCREF(callable);
		slot->callable = callable;
		slot->active   = true;
		slot->once     = (bool)once;

		if (once)
			slot->ev = op_event_addonce(safe_name, py_timer_fire,
			                            slot, (time_t)interval);
		else
			slot->ev = op_event_add(safe_name, py_timer_fire,
			                        slot, (time_t)interval);

		if (slot->ev == NULL) {
			/* Event allocation failed — clean up slot to avoid zombie. */
			Py_DECREF(slot->callable);
			slot->callable = NULL;
			slot->active   = false;
			ilog(L_MAIN, "pymod: failed to allocate event for timer '%s'",
			     safe_name);
			continue;
		}

		/*
		 * Record (name, callable) for cleanup on unload.
		 *
		 * Storing the callable alongside the name lets pymod_unload
		 * verify identity before cancelling: if a one-shot timer fires
		 * and its slot is later reused by a different module under the
		 * same name, the callable pointer will differ and we will not
		 * wrongly cancel the other module's timer.
		 *
		 * slot->callable already holds a strong reference; PyTuple_Pack
		 * takes its own, giving two total — one for the slot, one here.
		 */
		PyObject *nm = PyUnicode_FromString(safe_name);
		if (nm != NULL) {
			PyObject *reg_entry = PyTuple_Pack(2, nm, slot->callable);
			Py_DECREF(nm);
			if (reg_entry != NULL) {
				if (PyList_Append(state->registered_timers, reg_entry) < 0)
					PyErr_Clear();
				Py_DECREF(reg_entry);
			}
		}
	}

	Py_DECREF(timers);
}

/*
 * pymod_load — public entry point called by modules.c
 */
bool
pymod_load(const char *path, struct module *mod)
{
	/* Derive a Python module name from the filename without extension */
	char basename_buf[PATH_MAX];
	op_strlcpy(basename_buf, path, sizeof basename_buf);

	/* Strip path prefix */
	char *base = strrchr(basename_buf, OP_PATH_SEPARATOR);
	base = base ? base + 1 : basename_buf;

	/* Strip .py suffix */
	char *dot = strrchr(base, '.');
	if (dot && strcmp(dot, ".py") == 0)
		*dot = '\0';

	/* Replace hyphens with underscores (Python identifiers) */
	for (char *p = base; *p; p++)
		if (*p == '-') *p = '_';

	/* Add the directory containing the .py file to sys.path so the file
	 * can import sibling modules. */
	char dir_buf[PATH_MAX];
	op_strlcpy(dir_buf, path, sizeof dir_buf);
	char *slash = strrchr(dir_buf, OP_PATH_SEPARATOR);
	if (slash) *slash = '\0';
	else op_strlcpy(dir_buf, ".", sizeof dir_buf);

	PyObject *sys_path = PySys_GetObject("path");
	PyObject *dir_obj  = PyUnicode_FromString(dir_buf);
	if (sys_path && dir_obj && PyList_Check(sys_path)) {
		int contains = PySequence_Contains(sys_path, dir_obj);
		if (contains == 0) {
			if (PyList_Insert(sys_path, 0, dir_obj) < 0)
				PyErr_Clear(); /* non-fatal: module search will still work */
		} else if (contains < 0) {
			PyErr_Clear();
		}
	} else {
		PyErr_Clear();
	}
	Py_XDECREF(dir_obj);

	/*
	 * Import the Python file as a module.
	 *
	 * Module loading is a Python entry point just like hook/command dispatch:
	 * the import machinery calls __import__, executes the module body, and
	 * may trigger attribute lookups, metaclass calls, and descriptor protocol
	 * steps — all of which are mediated by Py_EnterRecursiveCall internally.
	 * Complex stdlib imports (threading, subprocess, typing, …) chain through
	 * many importlib frames; each frame and each internal Py_EnterRecursiveCall
	 * use decrements c_recursion_remaining.  If enough of those accumulate,
	 * _Py_CheckRecursiveCall fires the C-level fatal path (→ SIGABRT) before
	 * the Python-frame limit (Py_SetRecursionLimit) can raise the catchable
	 * RecursionError.
	 *
	 * Wrapping with Py_EnterRecursiveCall here mirrors the identical guard in
	 * py_hook_dispatch / py_cmd_dispatch / py_timer_fire and catches any
	 * near-exhaustion of c_recursion_remaining before we hand control to
	 * Python, converting a fatal abort into a logged load failure.
	 */
	if (Py_EnterRecursiveCall(" in Ophion module import")) {
		PyErr_Clear();
		ilog(L_MAIN, "pymod: aborting import of %s — "
		     "Python C-recursion budget exhausted before module load", base);
		return false;
	}
	PyObject *py_module = PyImport_ImportModule(base);
	Py_LeaveRecursiveCall();
	if (py_module == NULL) {
		py_log_exception("pymod_load import");
		return false;
	}

	/* Call modinit() if present.
	 *
	 * modinit() is user Python code that may call any ophion API function,
	 * schedule timers, or invoke IRC functions that fire hook chains.  Protect
	 * it with Py_EnterRecursiveCall for the same reason the dispatch entry
	 * points are protected: if the C-recursion budget is near zero we would
	 * otherwise trigger a fatal abort inside _Py_CheckRecursiveCall rather
	 * than a catchable RecursionError.
	 */
	PyObject *modinit = PyObject_GetAttrString(py_module, "modinit");
	if (modinit != NULL) {
		if (Py_EnterRecursiveCall(" in Ophion modinit")) {
			PyErr_Clear();
			ilog(L_MAIN, "pymod: aborting modinit() for %s — "
			     "Python C-recursion budget exhausted", base);
			Py_DECREF(modinit);
			Py_DECREF(py_module);
			return false;
		}
		PyObject *ret = PyObject_CallNoArgs(modinit);
		Py_LeaveRecursiveCall();
		Py_DECREF(modinit);
		if (ret == NULL) {
			py_log_exception("pymod modinit");
			Py_DECREF(py_module);
			return false;
		}
		int ok_val = PyObject_IsTrue(ret);
		Py_DECREF(ret);
		if (ok_val < 0) {
			py_log_exception("pymod modinit __bool__");
			Py_DECREF(py_module);
			return false;
		}
		if (!ok_val) {
			ilog(L_MAIN, "pymod: module %s modinit() returned False", base);
			Py_DECREF(py_module);
			return false;
		}
	} else {
		PyErr_Clear();
	}

	/* Allocate state */
	struct pymod_state *state = op_malloc(sizeof(*state));
	state->module_obj         = py_module;
	state->registered_cmds   = PyList_New(0);
	state->registered_hooks  = PyList_New(0);
	state->registered_timers = PyList_New(0);
	state->cmd_msgs          = NULL;
	state->n_cmd_msgs        = 0;

	if (!state->registered_cmds || !state->registered_hooks || !state->registered_timers) {
		py_log_exception("pymod_load state alloc");
		Py_XDECREF(state->registered_cmds);
		Py_XDECREF(state->registered_hooks);
		Py_XDECREF(state->registered_timers);
		Py_DECREF(py_module);
		op_free(state);
		return false;
	}

	/* Register commands and hooks */
	if (!register_commands_from_module(py_module, state) ||
	    !register_hooks_from_module(py_module, state))
	{
		Py_DECREF(state->registered_cmds);
		Py_DECREF(state->registered_hooks);
		Py_DECREF(state->registered_timers);
		Py_DECREF(py_module);
		op_free(state);
		return false;
	}

	/* Register timers declared via @ophion.timer or ophion.schedule() */
	register_timers_from_module(py_module, state);

	/* Fill module struct */
	mod->mapi_version = MAPI_VERSION(MAPI_V3);
	mod->address      = state;
	mod->mapi_header  = NULL; /* not a C mapi header */

	/* Extract version and description strings */
	PyObject *ver_obj  = PyObject_GetAttrString(py_module, "version");
	PyObject *desc_obj = PyObject_GetAttrString(py_module, "description");

	/* PyUnicode_AsUTF8() returns NULL when the attribute exists but is not
	 * a str (e.g. version = 1 or version = b"1.0").  Passing NULL to
	 * op_strdup() calls strdup(NULL) which is UB and typically crashes.
	 * Guard both conversions and clear any resulting exception. */
	{
		const char *vs = ver_obj  ? PyUnicode_AsUTF8(ver_obj)  : NULL;
		const char *ds = desc_obj ? PyUnicode_AsUTF8(desc_obj) : NULL;
		PyErr_Clear(); /* clear TypeError / AttributeError from either call */
		mod->version     = op_strdup(vs ? vs : "<python>");
		mod->description = op_strdup(ds ? ds : "<Python module>");
	}

	Py_XDECREF(ver_obj);
	Py_XDECREF(desc_obj);

	ilog(L_MAIN, "Loaded Python module %s (%s)", base, mod->description);
	return true;
}

/*
 * pymod_unload — public entry point called by modules.c
 */
void
pymod_unload(struct module *mod)
{
	struct pymod_state *state = (struct pymod_state *)mod->address;
	if (state == NULL)
		return;

	/*
	 * Claim ownership immediately by clearing mod->address.  If moddeinit()
	 * or any hook it fires causes a re-entrant call to pymod_unload() for
	 * this same module (e.g. an /UNLOAD command issued from within the
	 * module's own teardown handler), the NULL check above will short-circuit
	 * the second call and prevent double-free of the state struct.
	 */
	mod->address = NULL;

	/* Call moddeinit() if present.
	 *
	 * Guard with Py_EnterRecursiveCall for the same reason modinit() is
	 * guarded: moddeinit() is a Python entry point that may trigger
	 * hook chains, IRC functions, or heavy stdlib teardown.  If the C
	 * recursion budget is near zero when /modreload is issued from inside
	 * a command or hook handler, the bare PyObject_CallNoArgs() path hits
	 * _Py_CheckRecursiveCall → Py_FatalError → SIGABRT.  The guard
	 * converts that fatal path into a logged skip instead. */
	PyObject *moddeinit = PyObject_GetAttrString(state->module_obj, "moddeinit");
	if (moddeinit != NULL) {
		if (Py_EnterRecursiveCall(" in Ophion moddeinit")) {
			PyErr_Clear();
			ilog(L_MAIN, "pymod: skipping moddeinit() — "
			     "Python C-recursion budget exhausted");
		} else {
			PyObject *ret = PyObject_CallNoArgs(moddeinit);
			Py_LeaveRecursiveCall();
			Py_XDECREF(ret);
			if (PyErr_Occurred())
				py_log_exception("pymod moddeinit");
		}
		Py_DECREF(moddeinit);
	} else {
		PyErr_Clear();
	}

	/* Remove command handlers from dispatch table */
	if (state->registered_cmds) {
		Py_ssize_t n = PyList_GET_SIZE(state->registered_cmds);
		for (Py_ssize_t i = 0; i < n; i++) {
			PyObject *entry = PyList_GET_ITEM(state->registered_cmds, i);
			PyObject *cmd_obj  = PyTuple_GET_ITEM(entry, 0);
			PyObject *type_obj = PyTuple_GET_ITEM(entry, 1);
			PyObject *key = PyTuple_Pack(2, cmd_obj, type_obj);
			if (key) {
				PyDict_DelItem(py_cmd_table, key);
				Py_DECREF(key);
			} else {
				PyErr_Clear();
			}
		}
		Py_DECREF(state->registered_cmds);
	}

	/* Unregister commands from parse dispatch */
	for (int i = 0; i < state->n_cmd_msgs; i++) {
		struct Message *msg = state->cmd_msgs[i];
		if (msg) {
			mod_del_cmd(msg);
			op_free((void *)msg->cmd);
			op_free(msg);
		}
	}
	op_free(state->cmd_msgs);

	/* Cancel timers registered by this module. */
	if (state->registered_timers) {
		Py_ssize_t n = PyList_GET_SIZE(state->registered_timers);
		for (Py_ssize_t i = 0; i < n; i++) {
			PyObject *entry = PyList_GET_ITEM(state->registered_timers, i);

			/*
			 * Entries are (name_str, callable) tuples.  Extract the
			 * callable so we can compare by pointer identity below.
			 * If the entry is not a tuple (shouldn't happen), skip it.
			 */
			if (!PyTuple_Check(entry) || PyTuple_GET_SIZE(entry) < 2)
				continue;
			PyObject *expected_callable = PyTuple_GET_ITEM(entry, 1);

			for (int j = 0; j < py_timer_count; j++) {
				struct py_timer_slot *t = &py_timer_slots[j];
				if (!t->active)
					continue;
				/*
				 * Match by callable identity, not by name.  If a
				 * one-shot timer from this module already fired, its
				 * slot may have been reused by another module under
				 * the same name.  Comparing callable pointers ensures
				 * we only cancel our own timer.
				 */
				if (t->callable != expected_callable)
					continue;
				if (t->ev != NULL) {
					op_event_delete(t->ev);
					t->ev = NULL;
				}
				Py_XDECREF(t->callable);
				t->callable = NULL;
				t->active   = false;
				break;
			}
		}
		Py_DECREF(state->registered_timers);
	}

	/*
	 * Cancel any timers dynamically registered after module load via
	 * ophion.schedule() / ophion.schedule_once().  Those calls append to
	 * the Python module's _ophion_timers list at runtime, but
	 * state->registered_timers was populated only once (at load time) so
	 * they are not in that list.  Re-read _ophion_timers here to catch
	 * the late-registered entries; already-cancelled slots are skipped by
	 * the t->active guard.
	 *
	 * Each entry is a (name, callable, interval, once) tuple; callable is
	 * at index 1, the same layout used by register_timers_from_module.
	 */
	{
		PyObject *ophion_timers = PyObject_GetAttrString(state->module_obj,
		                                                 "_ophion_timers");
		if (ophion_timers != NULL && PyList_Check(ophion_timers)) {
			Py_ssize_t nt = PyList_GET_SIZE(ophion_timers);
			for (Py_ssize_t i = 0; i < nt; i++) {
				PyObject *entry = PyList_GET_ITEM(ophion_timers, i);
				if (!PyTuple_Check(entry) || PyTuple_GET_SIZE(entry) < 2)
					continue;
				PyObject *expected_callable = PyTuple_GET_ITEM(entry, 1);
				for (int j = 0; j < py_timer_count; j++) {
					struct py_timer_slot *t = &py_timer_slots[j];
					if (!t->active || t->callable != expected_callable)
						continue;
					if (t->ev != NULL) {
						op_event_delete(t->ev);
						t->ev = NULL;
					}
					Py_XDECREF(t->callable);
					t->callable = NULL;
					t->active   = false;
					break;
				}
			}
		} else {
			PyErr_Clear();
		}
		Py_XDECREF(ophion_timers);
	}

	/* Remove hook handlers — only the callables that belong to this module. */
	if (state->registered_hooks) {
		Py_ssize_t n = PyList_GET_SIZE(state->registered_hooks);
		for (Py_ssize_t i = 0; i < n; i++) {
			PyObject *entry    = PyList_GET_ITEM(state->registered_hooks, i);
			int slot           = (int)PyLong_AsLong(PyTuple_GET_ITEM(entry, 0));
			PyObject *callable = PyTuple_GET_ITEM(entry, 1);

			if (slot < 0 || slot >= py_hook_count)
			{
				PyErr_Clear();
				continue;
			}
			PyObject *handlers = py_hook_registry[slot].handlers;
			if (handlers == NULL) continue;

			/* Walk backwards so index removal doesn't shift items we
			 * haven't visited yet.  Compare by identity: these are
			 * exactly the PyObject* we appended at load time. */
			Py_ssize_t nh = PyList_GET_SIZE(handlers);
			for (Py_ssize_t j = nh - 1; j >= 0; j--) {
				if (PyList_GET_ITEM(handlers, j) == callable)
					PyList_SetSlice(handlers, j, j + 1, NULL);
			}
		}
		Py_DECREF(state->registered_hooks);
	}

	/* Decrement the Python module reference */
	Py_XDECREF(state->module_obj);
	op_free(state);
	/* mod->address was already set to NULL at the top of this function. */
}

/* =========================================================================
 * pymod_init — called once at ircd startup
 * ====================================================================== */

void
pymod_init(void)
{
	/*
	 * Reset lazily-cached state.  If the Python interpreter is ever torn
	 * down and reinitialised, the old pointers/IDs would reference freed
	 * objects or stale hook tables; reset them here to force fresh
	 * resolution after init.
	 */
	Py_CLEAR(py_make_hookdata_fn);
	py_channel_join_hook_id = -1;

	/* Register the built-in _ircd extension before any Python init step
	 * so that "import _ophion_ircd" works from within the interpreter.
	 * This must be called before Py_InitializeFromConfig(). */
	if (PyImport_AppendInittab("_ophion_ircd", PyInit_ophion_ircd) < 0) {
		ilog(L_MAIN, "pymod: could not register _ophion_ircd extension");
		return;
	}

	/*
	 * Use the structured PyConfig / Py_InitializeFromConfig() API
	 * (available since Python 3.8) rather than the legacy Py_Initialize().
	 *
	 * Python 3.14 introduced stricter GIL / thread-state invariant checks
	 * inside the CPython bootstrapping path.  Py_Initialize() trips these
	 * assertions — specifically around _PyThreadState_Init() — because it
	 * internally reaches code that now asserts "must be called with the GIL
	 * held, after Python init" before that state has been fully established.
	 * The result is an unconditional Py_FatalError → abort() → SIGABRT
	 * at startup, visible in the core as:
	 *
	 *   pymod_init → Py_Initialize → <libpython fatal path> → abort
	 *
	 * Py_InitializeFromConfig() routes through the newer initialisation
	 * machinery that correctly sequences GIL creation, thread-state setup,
	 * and bootstrap imports, avoiding the assertion.  It is the recommended
	 * embedding entry point for Python 3.12+ and the required one for 3.14+.
	 */
	PyConfig config;
	PyConfig_InitPythonConfig(&config);

	/*
	 * Embedding-critical settings:
	 *
	 * parse_argv = 0: Do not treat the ircd's command-line arguments as
	 * Python arguments.  Without this, Python tries to interpret flags
	 * like "-f /etc/ophion/ophion.conf" as Python options, which can
	 * cause unexpected failures or crashes inside Py_InitializeFromConfig
	 * on Python 3.12+ (particularly the path-calculation machinery that
	 * runs early in _PyThreadState_Init).
	 *
	 * install_signal_handlers = 0: Do not let CPython install SIGINT /
	 * SIGTERM handlers.  The ircd manages its own signal disposition;
	 * letting Python clobber them would break graceful shutdown and
	 * SIGTERM handling.
	 *
	 * pathconfig_warnings = 0: Suppress warnings about path configuration
	 * failures.  On some deployments the Python installation layout differs
	 * from what CPython expects; without this flag the path-config code
	 * calls Py_FatalError for non-fatal mismatches, causing SIGABRT before
	 * we even reach the Py_IsInitialized() check.
	 */
	config.parse_argv              = 0;
	config.install_signal_handlers = 0;
	config.pathconfig_warnings     = 0;

	PyStatus status = Py_InitializeFromConfig(&config);
	PyConfig_Clear(&config);

	if (PyStatus_Exception(status)) {
		ilog(L_MAIN, "pymod: Py_InitializeFromConfig() failed%s%s — "
		     "Python modules disabled",
		     status.err_msg ? ": " : "",
		     status.err_msg ? status.err_msg : "");
		/* PyStatus_IsExit() means a clean "--help" / "--version" exit;
		 * PyStatus_IsError() means a real failure.  Either way we cannot
		 * continue with Python support. */
		return;
	}

	if (!Py_IsInitialized()) {
		ilog(L_MAIN, "pymod: Python interpreter did not initialise — "
		     "Python modules disabled");
		return;
	}

	/*
	 * Lower the Python-level recursion limit to a value that triggers a
	 * catchable RecursionError well before CPython's C-level fatal
	 * threshold (c_recursion_remaining, capped at 500 in CPython 3.12+).
	 *
	 * Without this, deeply nested Python calls exhaust the C-level counter
	 * and Py_FatalError() is invoked unconditionally.  That fatal-error
	 * handler then tries to flush stdout/stderr via a Python method call,
	 * which hits the still-exhausted counter, triggers a second
	 * Py_FatalError, and finally calls abort() — producing the SIGABRT
	 * seen in the Valgrind trace.
	 *
	 * Setting the Python limit to 200 ensures RecursionError (catchable,
	 * handled safely by py_log_exception) fires at ≤ 200 frames, leaving
	 * ≥ 300 C-recursion units as headroom for CPython's own machinery.
	 */
	Py_SetRecursionLimit(200);

	py_cmd_table = PyDict_New();
	if (py_cmd_table == NULL) {
		ilog(L_MAIN, "pymod: failed to allocate command dispatch table");
		return;
	}

	/* Prepend the python/ package directory to sys.path so that
	 * "import ophion" finds our package. */
	PyObject *sys_path = PySys_GetObject("path");
	PyObject *pkg_dir  = PyUnicode_FromString(ircd_paths[IRCD_PATH_PYTHON_MODULES]);
	if (sys_path && pkg_dir && PyList_Check(sys_path)) {
		if (PyList_Insert(sys_path, 0, pkg_dir) < 0)
			PyErr_Clear(); /* non-fatal: ophion package import will fail gracefully */
	} else {
		PyErr_Clear();
	}
	Py_XDECREF(pkg_dir);

	ilog(L_MAIN, "pymod: Python %s embedded interpreter ready", Py_GetVersion());
}

/*
 * pymod_shutdown — tear down the embedded Python interpreter.
 *
 * Releases the global PyObject references held by pymod (py_cmd_table,
 * py_make_hookdata_fn) and then calls Py_Finalize() to free all CPython
 * internal allocations: unicode intern table, type objects, dict keys,
 * tracemalloc hash tables, and similar interpreter-lifetime state.
 *
 * Must be called during server shutdown after all Python modules have been
 * unloaded via pymod_unload(), so that no live PyObject references remain
 * on the call stack when Py_Finalize() tears down the interpreter.
 */
void
pymod_shutdown(void)
{
	if (!Py_IsInitialized())
		return;

	/*
	 * Safety check: Py_Finalize() must not be called while any Python
	 * dispatch is active.  If c_recursion_remaining is already depleted
	 * by live Python frames, flush_std_files() inside Py_Finalize() will
	 * hit the C-recursion fatal threshold and abort().  Under normal
	 * operation (SIGTERM deferred to the event loop) this counter is zero;
	 * log a warning if something unexpected has left it non-zero.
	 */
	if (py_dispatch_depth != 0) {
		ilog(L_MAIN, "pymod: WARNING pymod_shutdown called with "
		     "dispatch depth %d — forcing to 0 before Py_Finalize()",
		     py_dispatch_depth);
		py_dispatch_depth = 0;
	}

	Py_XDECREF(py_cmd_table);
	py_cmd_table = NULL;

	Py_XDECREF(py_make_hookdata_fn);
	py_make_hookdata_fn = NULL;

	Py_Finalize();
}

#endif /* HAVE_PYTHON3 */
