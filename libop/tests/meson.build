test_uring = executable('test_uring',
  'test_uring.c',
  dependencies: [liburing_dep],
  link_with: libop_lib,
  include_directories: [libop_inc],
)

test('uring', test_uring)
