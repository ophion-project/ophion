# Install the ophion Python package into the Python modules search path so
# that pymod.c can find it at runtime.  The package lives at:
#   {prefix}/modules/python/ophion/__init__.py
#
# This is only meaningful when Python support is enabled, but it's harmless
# to install the pure-Python file regardless — the C bridge (pymod.c) simply
# won't be compiled/linked without HAVE_PYTHON3, so the file is never loaded.

install_data(
  'ophion/__init__.py',
  install_dir: module_dir / 'python' / 'ophion')

# Install the ophion_ircv3 companion package alongside ophion.
# Provides IRCv3-specific helpers: message-tag parsing, Standard Replies,
# BATCH framing, account decorators, and typing-notification utilities.
install_data(
  'ophion_ircv3/__init__.py',
  install_dir: module_dir / 'python' / 'ophion_ircv3')
