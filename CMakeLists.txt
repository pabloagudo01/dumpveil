cmake_minimum_required(VERSION 3.16)
project(dumpveil VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DUMPVEIL_SANITIZE_TESTS "Build fuzz harness with ASan/UBSan" OFF)

add_executable(dumpveil src/main.cpp src/engine.cpp)
target_include_directories(dumpveil PRIVATE src)
if(MSVC)
  target_compile_options(dumpveil PRIVATE /W4 /O2 /DNDEBUG)
else()
  target_compile_options(dumpveil PRIVATE -Wall -Wextra -O2 -DNDEBUG)
endif()
# On macOS with Homebrew LLVM, link against its matching libc++ (same fallback as build.sh).
if(APPLE)
  foreach(_dv_cxxdir /opt/homebrew/opt/llvm/lib/c++ /usr/local/opt/llvm/lib/c++)
    if(EXISTS "${_dv_cxxdir}")
      target_link_directories(dumpveil PRIVATE "${_dv_cxxdir}")
      target_link_options(dumpveil PRIVATE "-Wl,-rpath,${_dv_cxxdir}")
      target_link_libraries(dumpveil PRIVATE c++ c++abi)
      break()
    endif()
  endforeach()
endif()
install(TARGETS dumpveil RUNTIME DESTINATION bin)

enable_testing()
add_test(NAME version COMMAND dumpveil version)

if(DUMPVEIL_SANITIZE_TESTS)
  add_executable(fuzz_harness tests/fuzz_harness.cpp src/engine.cpp)
  target_include_directories(fuzz_harness PRIVATE src)
  if(NOT MSVC)
    target_compile_options(fuzz_harness PRIVATE -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra)
    target_link_options(fuzz_harness PRIVATE -fsanitize=address,undefined)
  endif()
endif()

# WebAssembly build: use ./build_wasm.sh (wasi-sdk, reactor mode, exports dv_* C ABI).
# Example: WASI_SDK_PATH=../wasi-sdk ./build_wasm.sh
# CMake native target only; the WASI build sets --target=wasm32-wasip1, -mexec-model=reactor,
# --no-entry and --export-dynamic itself.
