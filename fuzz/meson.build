# fuzz/meson.build — libFuzzer targets for Ophion parsers
#
# All targets in this file are standalone (no ircd/libop linkage needed).
# Each target copies the logic under test inline so that fuzz builds are
# fully self-contained and can be compiled without the rest of the server.
#
# Enable with:
#   meson setup build -Dfuzzing=enabled
# or:
#   meson configure build -Dfuzzing=enabled
#
# Requirements:
#   - Clang with LLVM compiler-rt fuzzer runtime
#   - On Ubuntu/Debian: apt-get install libclang-rt-dev
#   - If clang cannot locate the runtime, pass the resource directory:
#       CC="clang -resource-dir=$(clang -print-resource-dir)" \
#         meson setup build -Dfuzzing=enabled
#
# Usage after build:
#   ./build/fuzz/fuzz_msgbuf  [corpus_dir/] [-max_len=2048]
#   ./build/fuzz/fuzz_msgpack [corpus_dir/] [-max_len=4096]
#   ./build/fuzz/fuzz_dns     [corpus_dir/] [-max_len=1024]
#   ./build/fuzz/fuzz_wsframe [corpus_dir/] [-max_len=32768]

if not get_option('fuzzing').enabled()
  subdir_done()
endif

# libFuzzer requires -fsanitize=fuzzer (implies -fsanitize=coverage).
# Combine with AddressSanitizer for maximum bug-finding power.
_fuzz_flags = ['-fsanitize=fuzzer,address', '-O1', '-g']

# Verify the compiler supports -fsanitize=fuzzer before building any target.
if not cc.has_argument('-fsanitize=fuzzer')
  warning('fuzz: compiler does not support -fsanitize=fuzzer — skipping fuzz targets')
  subdir_done()
endif

# Targets — each is a self-contained C file with LLVMFuzzerTestOneInput.
foreach _tgt : ['fuzz_msgbuf', 'fuzz_msgpack', 'fuzz_dns', 'fuzz_wsframe']
  executable(_tgt,
    _tgt + '.c',
    c_args:   _fuzz_flags,
    link_args: _fuzz_flags,
    install:  false,
  )
endforeach
