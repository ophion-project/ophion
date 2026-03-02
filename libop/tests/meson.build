if liburing_dep.found()
  test_uring = executable('test_uring',
    'test_uring.c',
    dependencies: [liburing_dep],
    link_with: libop_lib,
    include_directories: [libop_inc],
  )
  test('uring', test_uring)
endif

test_htab = executable('test_htab',
  'test_htab.c',
  link_with: libop_lib,
  include_directories: [libop_inc],
)

test('htab', test_htab)
