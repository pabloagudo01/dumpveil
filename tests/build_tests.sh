#!/bin/sh
# Build fuzz harness with AddressSanitizer + UndefinedBehaviorSanitizer (C++17, clang or gcc).
set -e
cd "$(dirname "$0")/.."
mkdir -p bin tests/logs
if [ -z "${CXX:-}" ]; then
  for c in clang++ g++; do
    if command -v "$c" >/dev/null 2>&1; then CXX="$c"; break; fi
  done
fi
if [ -z "${CXX:-}" ] || ! command -v "$CXX" >/dev/null 2>&1; then
  echo "no C++ compiler found (set CXX=clang++ or g++)" >&2
  exit 1
fi
EXTRA=""
for d in /opt/homebrew/opt/llvm/lib/c++ /usr/local/opt/llvm/lib/c++; do
  if [ -d "$d" ]; then EXTRA="-L$d -Wl,-rpath,$d -lc++ -lc++abi"; break; fi
done
# shellcheck disable=SC2086
"$CXX" -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra \
  -o bin/fuzz_harness tests/fuzz_harness.cpp src/engine.cpp $EXTRA
ls -lh bin/fuzz_harness
