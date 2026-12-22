#!/bin/sh
# Build DumpVeil for WebAssembly (wasm32-wasip1) with wasi-sdk 35 + noeh libc++ (-fno-exceptions).
# Outputs:
#   wasm/dumpveil.wasm      reactor module exporting the dv_* C ABI (used by web/index.html and Node tests)
#   build/dumpveil.wasi     optional WASI command build of the CLI (for wasmtime/wasmer users)
# Discovery order for wasi-sdk 35: WASI_SDK_PATH, ../wasi-sdk, common local names. You can override
# WASI_SYSROOT, WASI_RESOURCE_DIR and WASI_CXX explicitly.
set -e
cd "$(dirname "$0")"
S="${WASI_SYSROOT:-}"
R="${WASI_RESOURCE_DIR:-}"
ROOT="${WASI_SDK_PATH:-}"
if [ -z "$ROOT" ]; then
  for d in "$PWD/../wasi-sdk" "$PWD/../wasi-sdk-35.0-arm64-macos" "$PWD/../wasi-sdk-35.0-x86_64-linux" \
           "$HOME/wasi-sdk-35.0-arm64-macos" "$HOME/wasi-sdk-35.0-x86_64-linux" "$HOME/wasi-sdk"; do
    if [ -d "$d/share/wasi-sysroot" ]; then ROOT="$d"; break; fi
  done
fi
if [ -z "$S" ] && [ -n "$ROOT" ] && [ -d "$ROOT/share/wasi-sysroot" ]; then S="$ROOT/share/wasi-sysroot"; fi
if [ -z "$R" ] && [ -n "$ROOT" ] && [ -d "$ROOT/lib/clang" ]; then
  for rr in "$ROOT"/lib/clang/*; do
    if [ -d "$rr" ]; then R="$rr"; break; fi
  done
fi
if [ -z "$S" ] || [ ! -d "$S/lib/wasm32-wasip1/noeh" ]; then
  echo "wasi-sysroot not found; set WASI_SYSROOT and WASI_RESOURCE_DIR (wasi-sdk 35)" >&2
  exit 1
fi
if [ -z "$R" ] || [ ! -d "$R" ]; then
  echo "wasi-sdk clang resource dir not found; set WASI_RESOURCE_DIR (wasi-sdk 35)" >&2
  exit 1
fi
CXX="${WASI_CXX:-}"
if [ -z "$CXX" ]; then
  if [ -n "$ROOT" ] && [ -x "$ROOT/bin/clang++" ]; then
    CXX="$ROOT/bin/clang++"
  elif command -v clang++ >/dev/null 2>&1; then
    CXX="clang++"
  else
    echo "clang++ not found; set WASI_CXX to the wasi-sdk clang++ binary" >&2
    exit 1
  fi
fi
FLAGS="--target=wasm32-wasip1 --sysroot=$S -resource-dir=$R -fno-exceptions -L$S/lib/wasm32-wasip1/noeh -O3 -std=c++17 -DNDEBUG -Wall -Wextra"
mkdir -p wasm build
echo "Building WASI browser API with $CXX"
"$CXX" $FLAGS -mexec-model=reactor -Wl,-z,stack-size=16777216 -Wl,--strip-debug \
  -Wl,--export=malloc -Wl,--export=free -Wl,--export-memory -Wl,--export=_initialize \
  -Wl,--export=dv_abi_version -Wl,--export=dv_run -Wl,--export=dv_out_ptr -Wl,--export=dv_out_len \
  -Wl,--export=dv_report_ptr -Wl,--export=dv_report_len -Wl,--export=dv_html_ptr -Wl,--export=dv_html_len \
  -Wl,--export=dv_rc -Wl,--export=dv_engine_version \
  -o wasm/dumpveil.wasm src/wasm_api.cpp src/engine.cpp
echo "Building WASI CLI (optional) with $CXX"
"$CXX" $FLAGS -Wl,-z,stack-size=16777216 -Wl,--strip-debug -o build/dumpveil.wasi src/main.cpp src/engine.cpp

# wasi-sdk's prebuilt libc++abi embeds its CI build-machine source path (under the
# runner home directory) as an abort-message string constant. Neutralise that constant
# (same byte length, NUL-padded) so published binaries contain no absolute local path.
python3 - wasm/dumpveil.wasm build/dumpveil.wasi <<'PY'
import sys
OLD = b"/" b"Users/runner/work/wasi-sdk/wasi-sdk/src/llvm-project/libcxxabi/src/private_typeinfo.cpp"
NEW = b"wasi-sdk/libcxxabi/src/private_typeinfo.cpp"
assert len(NEW) <= len(OLD)
repl = NEW + b"\x00" * (len(OLD) - len(NEW))
for name in sys.argv[1:]:
    data = open(name, "rb").read()
    if OLD in data:
        data = data.replace(OLD, repl)
        open(name, "wb").write(data)
        print(f"neutralised wasi-sdk build path in {name}")
    if b"/" b"Users/" in data:
        sys.exit(f"unexpected absolute runner path remains in {name}")
PY
ls -lh wasm/dumpveil.wasm build/dumpveil.wasi
