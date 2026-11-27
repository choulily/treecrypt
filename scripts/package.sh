#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${ROOT}/build"
DIST="${ROOT}/dist"

cmake -S "${ROOT}" -B "${BUILD}" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DTREECRYPT_BUILD_GUI=ON -DTREECRYPT_BUILD_TESTS=ON
cmake --build "${BUILD}" -j

rm -rf "${DIST}"
cmake --install "${BUILD}" --prefix "${DIST}" >/dev/null

mkdir -p "${DIST}/bin"
cp "${BUILD}/treecrypt-embed-demo" "${DIST}/bin/"
cp "${ROOT}/README.md" "${ROOT}/SECURITY.md" "${ROOT}/LICENSE" "${DIST}/"
mkdir -p "${DIST}/examples"
cp "${ROOT}/examples/embed.cpp" "${DIST}/examples/"
mkdir -p "${DIST}/scripts"
cp "${ROOT}/scripts/build-windows-cli.sh" "${DIST}/scripts/"

# Windows headless encryption/decryption CLI. The Windows build is produced by
# scripts/build-windows-cli.sh (LLVM-MinGW + static libsodium + SQLite).
if [ -f "${ROOT}/build-windows/treecrypt.exe" ]; then
    mkdir -p "${DIST}/windows"
    cp "${ROOT}/build-windows/treecrypt.exe" "${DIST}/windows/"
    cp "${ROOT}/packaging/README-WINDOWS.md" "${DIST}/windows/"
    cp "${ROOT}/packaging/7zr.exe" "${DIST}/windows/"
    cp "${ROOT}/packaging/7-Zip-License.txt" "${DIST}/windows/"
    cp "${ROOT}/packaging/libsodium-LICENSE" "${DIST}/windows/"
    cp "${ROOT}/packaging/THIRD-PARTY-NOTICES.txt" "${DIST}/windows/"
    cp "${ROOT}/LICENSE" "${ROOT}/SECURITY.md" "${DIST}/windows/"
    cat > "${DIST}/windows/BUILD-INFO-WINDOWS.txt" <<WINEOF
TreeCrypt Windows x86-64 headless CLI
Built: $(date -u +%FT%TZ)
Target: Windows 10/11 x86-64, console subsystem, UCRT
Dependencies: bundled 7zr.exe; statically linked libsodium and SQLite
No Windows GUI is built by design.
WINEOF
fi

cat > "${DIST}/BUILD-INFO.txt" <<EOF
TreeCrypt $( "${DIST}/bin/treecrypt" --version | awk '{print $2}' )
Built: $(date -u +%FT%TZ)
Platform: $(uname -s -m)
Runtime dependencies: libsodium, sqlite3, 7z (7-Zip >= 21 recommended)
ELF runtime bindings:
EOF
ldd "${DIST}/bin/treecrypt" >> "${DIST}/BUILD-INFO.txt" || true

echo "Packaged into ${DIST}"
find "${DIST}" -maxdepth 3 -type f | sort
