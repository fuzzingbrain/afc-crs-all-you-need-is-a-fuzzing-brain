#!/usr/bin/env bash
set -euo pipefail
cd "$SRC/zlib"
./configure --static
make -j2
$CC $CFLAGS -I. "$SRC/compress_fuzzer.c" -c -o /tmp/compress_fuzzer.o
$CXX $CXXFLAGS /tmp/compress_fuzzer.o -o "$OUT/compress_fuzzer" $LIB_FUZZING_ENGINE ./libz.a
