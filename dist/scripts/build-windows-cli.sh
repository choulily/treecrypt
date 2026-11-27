#!/usr/bin/env bash
# Cross-build the Windows x86-64 encryption/decryption CLI with LLVM-MinGW.
#
# Required environment:
#   MINGW_PREFIX        LLVM-MinGW prefix containing bin/x86_64-w64-mingw32-clang++
#   SODIUM_PREFIX       libsodium MinGW prefix (include/ and lib/libsodium.a)
#   SQLITE_AMALGAMATION directory containing sqlite3.c/sqlite3.h
# Optional:
#   OUTPUT              output executable path (default build-windows/treecrypt.exe)
#
# The resulting executable is console-subsystem, statically links libsodium
# and SQLite, and requires the Microsoft UCRT (included in Windows 10/11) plus
# 7z.exe/7zr.exe at runtime. Put 7zr.exe next to treecrypt.exe for a
# self-contained CLI package.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${MINGW_PREFIX:?set MINGW_PREFIX to the LLVM-MinGW prefix}"
: "${SODIUM_PREFIX:?set SODIUM_PREFIX to the libsodium MinGW prefix}"
: "${SQLITE_AMALGAMATION:?set SQLITE_AMALGAMATION to the sqlite amalgamation directory}"

CXX="${MINGW_PREFIX}/bin/x86_64-w64-mingw32-clang++"
CC="${MINGW_PREFIX}/bin/x86_64-w64-mingw32-clang"
OUTPUT="${OUTPUT:-${ROOT}/build-windows/treecrypt.exe}"
BUILD_DIR="${ROOT}/build-windows"
OBJ_DIR="${BUILD_DIR}/obj"

test -x "${CXX}" || { echo "missing compiler: ${CXX}" >&2; exit 1; }
test -f "${SODIUM_PREFIX}/lib/libsodium.a" || { echo "missing static libsodium.a" >&2; exit 1; }
test -f "${SQLITE_AMALGAMATION}/sqlite3.c" || { echo "missing sqlite3.c" >&2; exit 1; }

mkdir -p "${OBJ_DIR}" "$(dirname "${OUTPUT}")"
"${CC}" -O2 -DNDEBUG -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION \
    -I"${SQLITE_AMALGAMATION}" -c "${SQLITE_AMALGAMATION}/sqlite3.c" -o "${OBJ_DIR}/sqlite3.o"

CXXFLAGS=(
    -std=c++20 -O2 -DNDEBUG
    -I"${ROOT}/include" -I"${ROOT}/src"
    -I"${SODIUM_PREFIX}/include" -I"${SQLITE_AMALGAMATION}"
    -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN
)
FILES=(src/util.cpp src/crypto.cpp src/process.cpp src/sevenzip.cpp
       src/vault.cpp src/encryptor.cpp src/decryptor.cpp cli/main.cpp)
for file in "${FILES[@]}"; do
    "$CXX" "${CXXFLAGS[@]}" -c "${ROOT}/${file}" \
        -o "${OBJ_DIR}/$(basename "${file}" .cpp).o"
done
"$CXX" -O2 -o "${OUTPUT}" "${OBJ_DIR}"/*.o \
    "${SODIUM_PREFIX}/lib/libsodium.a" \
    -lws2_32 -lbcrypt -ladvapi32 -luserenv \
    -static-libgcc -static-libstdc++
echo "built ${OUTPUT}"
