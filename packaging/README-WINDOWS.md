# TreeCrypt for Windows (encryption/decryption CLI)

This package contains the **headless Windows CLI**:

- `treecrypt.exe` — x86-64 console application
- `7zr.exe` — bundled standalone 7-Zip engine

There is intentionally **no Windows GUI**; the lookup GUI is Linux-only.
The CLI supports encryption, decryption, listing, verification, watch mode,
parts, sidecars, and key files.

## Requirements

- Windows 10/11 x86-64 (the Microsoft UCRT is part of Windows 10+)
- No DLLs are required: libsodium and SQLite are statically linked
- `7zr.exe` is bundled next to `treecrypt.exe`; TreeCrypt finds it automatically

## Quick start (PowerShell)

```powershell
# 1. Create a 32-byte master key outside the tree.
.\treecrypt.exe keygen C:\Keys\tree.key

# 2. Encrypt a tree into a parallel vault.
.\treecrypt.exe encrypt --keyfile C:\Keys\tree.key C:\Data C:\Data.treecrypt

# 3. Inspect / verify.
.\treecrypt.exe info --keyfile C:\Keys\tree.key C:\Data.treecrypt
.\treecrypt.exe verify --keyfile C:\Keys\tree.key C:\Data.treecrypt

# 4. Decrypt a copy.
.\treecrypt.exe decrypt --keyfile C:\Keys\tree.key C:\Data.treecrypt C:\Restored
```

Default sizing matches the Linux CLI: files >=20 MiB get their own archive,
smaller files are grouped per directory into <=20 MiB source groups, parts are
512 MiB, and archives <=200 MiB get a password-protected sidecar copy (disable
with `--sidecar-max 0`).

For unattended auto-encryption, use `watch` with a key outside the source tree:

```powershell
.\treecrypt.exe watch --auto-key --interval 30 --settle-seconds 5 C:\Data C:\Data.treecrypt
```

The default auto-key location is `%APPDATA%\treecrypt\auto.key`. If the source
contains the user profile, choose `--auto-key-path` elsewhere (TreeCrypt refuses
a key path inside the source or encrypted tree).

## Security notes

- Archive passwords are random per archive and wrapped in
  `C:\...\.treecrypt\treecrypt.db` by the master key.
- 7-Zip headers are encrypted; filenames are not visible without passwords.
- Keep `.treecrypt/treecrypt.db`, the key, and the encrypted tree backed up.
  Losing the DB or key makes decryption impossible.
- Read `SECURITY.md` in the main package for the threat model and limitations.
- This package's 7zr is standalone 7-Zip; see `7-Zip-License.txt`.

## Build from source

Use `scripts/build-windows-cli.sh` with LLVM-MinGW, libsodium, and the SQLite
amalgamation, or the CMake project on Windows with vcpkg. The GUI is never
built on Windows.
