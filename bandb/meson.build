# bandb/meson.build
#
# The subprocess binaries (bandb, bantool) and the rsdb helper library have
# been removed.  Ban persistence is now handled in-process by ircd/bans_db.c
# using the sqlite3 system library directly (same as ircd/services_db.c).
#
# The sqlite3 amalgamation files (sqlite3.c / sqlite3.h) are kept in this
# directory as the canonical copy used by both services_db.c and bans_db.c,
# but they are compiled into the ircd shared library via ircd/meson.build.
# Nothing is built here any more; the directory exists only as a container.
