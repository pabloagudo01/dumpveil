#!/bin/sh
# Build the native DumpVeil CLI (C++17, zero third-party dependencies).
set -e
cd "$(dirname "$0")"
mkdir -p bin
CXX="${CXX:-}"
if [ -z "$CXX" ]; then
  for c in /opt/homebrew/opt/llvm/bin/clang++ /usr/local/opt/llvm/bin/clang++ clang++ g++; do
    if command -v "$c" >/dev/null 2>&1; then CXX="$c"; break; fi
  done
fi
CXXFLAGS="${CXXFLAGS:--O2 -std=c++17 -Wall -Wextra -DNDEBUG}"
# On macOS with Homebrew LLVM 23, link against Homebrew's matching libc++ (the system libc++ may be older).
EXTRA=""
for d in /opt/homebrew/opt/llvm/lib/c++ /usr/local/opt/llvm/lib/c++; do
  if [ -d "$d" ]; then EXTRA="-L$d -Wl,-rpath,$d -lc++ -lc++abi"; break; fi
done
echo "Building DumpVeil CLI with $CXX"
# shellcheck disable=SC2086
"$CXX" $CXXFLAGS -o bin/dumpveil src/main.cpp src/engine.cpp $EXTRA
ls -lh bin/dumpveil
