/*
 * include/pymod.h — Python module bridge public interface
 *
 * Declares the three entry points called by modules.c when a .py module
 * is loaded or unloaded.  All other symbols are internal to pymod.c.
 *
 * When HAVE_PYTHON3 is not defined (Python dev headers absent at build
 * time) these stubs make modules.c compile cleanly without ifdefs.
 */

#ifndef INCLUDED_pymod_h
#define INCLUDED_pymod_h

struct module; /* forward declaration */

#ifdef HAVE_PYTHON3

/* Initialise the embedded Python interpreter.  Called once from
 * init_modules() when HAVE_PYTHON3 is defined. */
void pymod_init(void);

/* Shut down the embedded Python interpreter.  Releases internal PyObject
 * references and calls Py_Finalize().  Must be called during server shutdown
 * after all Python modules have been unloaded. */
void pymod_shutdown(void);

/* Load a Python module from an absolute filesystem path.
 * Fills in mod->mapi_version (MAPI_V3), mod->address, mod->version,
 * and mod->description.  Returns true on success. */
bool pymod_load(const char *path, struct module *mod);

/* Unload a Python module previously loaded with pymod_load(). */
void pymod_unload(struct module *mod);

#else /* !HAVE_PYTHON3 */

static inline void pymod_init(void) {}
static inline void pymod_shutdown(void) {}
static inline bool pymod_load(const char *path, struct module *mod)
{
	(void)path; (void)mod;
	return false;
}
static inline void pymod_unload(struct module *mod) { (void)mod; }

#endif /* HAVE_PYTHON3 */

#endif /* INCLUDED_pymod_h */
