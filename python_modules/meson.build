# Install bundled Python modules into the server's Python module directory
# so that pymod.c auto-loads them at startup.
#
# The destination is {prefix}/modules/python/ — the same directory that
# IRCD_PATH_PYTHON_MODULES points at.  Operators can drop additional .py
# files there at any time; they are loaded on the next /rehash or restart.

install_data(
  'm_example.py',
  'm_news.py',
  install_dir: module_dir / 'python')
