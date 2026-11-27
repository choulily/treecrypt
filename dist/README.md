# TreeCrypt

TreeCrypt encrypts a folder tree into a parallel tree of password-protected,
size-bounded 7-Zip archives and keeps an encrypted-name SQLite lookup database.
It is a C++20 core library plus a CLI, a Linux Qt lookup GUI, and a headless
Windows/library mode.

The original tree is never modified in copy mode. Files are grouped per source
directory so a download only has to fetch the archive for that branch:

```
source/                               encrypted tree/
  photo.png                            9x943ie9zy8cqs6ewu2thlivdx42/
  a/                                      v659azcnzzb8wv7pfqppjj9ekj7w.7z
    big.iso                              xtqrqpm8g7t1o6dbb11nxvvyou8a.7z
    b/                                 2hexp5m10v24d7q6tj1r08lapd2i/
      notes.txt                          04ecg7vsl992olns2lndehrwfyt2.7z
                                          ...
                                        .treecrypt/
                                          treecrypt.db
                                          parts/part-000001.json
```

Folders and archive filenames are random lowercase gibberish. Archive headers
are encrypted, so member names are not visible without the archive password.
The database stores original names, archive passwords, and file hashes inside
authenticated-encryption blobs; lookups use keyed path fingerprints.

## Features

- **Per-directory, size-bounded archives** — files `>= 20 MiB` get a private
  archive; smaller files are packed into archives of at most `20 MiB` of source
  bytes, independently per source directory. Both limits are configurable.
- **Random password per archive** — 48 random alphanumeric characters, wrapped
  in the vault database by the master key. 7-Zip uses AES-256 and
  `-mhe=on` encrypted headers.
- **Obfuscated layout** — random directory names, random archive names, and no
  original names in plaintext in archives, manifests, or the database.
- **200 MiB sidecar copies** — by default, an archive whose encrypted file size
  is at most 200 MiB gets a second, independently named encrypted 7z copy
  alongside it. This is the requested redundancy copy; it is **not** a
  password-free copy. It uses the same random archive password (stored in the
  vault), so it doubles storage for small archives. Use `--sidecar-max 0` to
  disable it.
- **Streaming upload parts** — encrypted archives are accumulated into parts of
  an adjustable size (default 512 MiB, or `--part-size 0` for one final part).
  When a part is ready, TreeCrypt writes a manifest and invokes an asynchronous
  upload command, then continues encrypting the next part. A SQLite `parts`
  table records status and manifests.
- **Three encryption workflows**:
  - full copy into a parallel tree (default),
  - in-place encryption (originals are verified, committed, then removed, and
    source directories are renamed; root directory name remains),
  - incremental/watch mode for new and changed files.
- **C++ library with its own database** — `libtreecrypt_core` creates, owns, and
  maintains `<encrypted-root>/.treecrypt/treecrypt.db`; integrating applications
  do not need SQL or archive-format code.
- **Linux lookup GUI** — browse decrypted names, search, inspect archive/part
  metadata, verify, and selectively decrypt. The GUI never encrypts.
- **Windows headless mode** — the core library and CLI build on Windows; no GUI
  is built. `treecrypt watch` provides auto-encryption with a key file, and the
  CLI can verify/decrypt manually when the vault database is available.
- **Verification** — archive integrity tests, archive SHA-256, per-file SHA-256,
  source-stat checks while archiving, and extracted-file hash verification.
  Sidecars are used as a fallback when a primary archive is damaged.

## Platform packages

This repository now produces both required headless encryption CLIs:

| Platform | Deliverable | UI |
|---|---|---|
| Linux | `dist/bin/treecrypt` | CLI (plus optional Qt lookup GUI) |
| Windows x86-64 | `dist/windows/treecrypt.exe` + bundled `7zr.exe` | CLI only |

The Windows CLI is statically linked against libsodium and SQLite and needs the
Windows 10/11 UCRT. It is built by `scripts/build-windows-cli.sh` with
LLVM-MinGW; no Windows GUI is built by design. See
`dist/windows/README-WINDOWS.md` and `scripts/build-windows-cli.sh`.

Both CLIs support the full encryption workflow: `keygen`, `encrypt`, `watch`,
`list`, `info`, `verify`, and `decrypt`. The Linux GUI remains lookup/decrypt
only, as requested.

## Quick start

Dependencies: CMake >= 3.20, a C++20 compiler, libsodium, SQLite3, and the
7-Zip command-line program (`7z`, `7zz`, or `7za`) at runtime. The GUI needs
Qt 6 Widgets.

### Windows CLI

The prebuilt Windows package is in `dist/windows`; `7zr.exe` is bundled next to
the executable:

```powershell
.\treecrypt.exe keygen C:\Keys\tree.key
.\treecrypt.exe encrypt --keyfile C:\Keys\tree.key C:\Data C:\Data.treecrypt
.\treecrypt.exe watch --auto-key C:\Data C:\Data.treecrypt
.\treecrypt.exe info --keyfile C:\Keys\tree.key C:\Data.treecrypt
.\treecrypt.exe decrypt --keyfile C:\Keys\tree.key C:\Data.treecrypt C:\Restored
```

### Linux CLI and library

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

# Create a raw 256-bit key outside the encrypted tree.
./build/treecrypt keygen /secure/offline/tree.key
chmod 600 /secure/offline/tree.key

# Full-copy encryption with defaults: 20 MiB groups, 512 MiB parts,
# 200 MiB sidecars.
./build/treecrypt encrypt --keyfile /secure/offline/tree.key ~/Photos

# Or use a passphrase file (mode 0600; never pass a passphrase as argv).
printf '%s\n' 'correct horse battery staple' > /secure/offline/pass
chmod 600 /secure/offline/pass
./build/treecrypt encrypt --passphrase-file /secure/offline/pass ~/Photos ~/Photos.vault

./build/treecrypt info --keyfile /secure/offline/tree.key ~/Photos.treecrypt
./build/treecrypt list --keyfile /secure/offline/tree.key --search raw ~/Photos.treecrypt
./build/treecrypt verify --keyfile /secure/offline/tree.key ~/Photos.treecrypt
./build/treecrypt decrypt --keyfile /secure/offline/tree.key ~/Photos.treecrypt ~/Restored
./build/treecrypt-gui ~/Photos.treecrypt
```

The vault database is at:

```
<encrypted-root>/.treecrypt/treecrypt.db
```

Back it up with the key. Losing either the database or the master key makes
lookups and decryption impossible; the random per-archive passwords exist only
inside the database, wrapped by the master key.

## Sizing and parts

Defaults:

| Setting | Default | CLI |
|---|---:|---|
| Solo threshold | 20 MiB | `--solo-size 20M` |
| Small-file group cap | 20 MiB source bytes | `--group-size 20M` |
| Upload part cap | 512 MiB encrypted bytes | `--part-size 512M`, `0` = one part |
| Sidecar threshold | 200 MiB encrypted bytes | `--sidecar-max 200M`, `0` = off |

Grouping is per source directory. A part never intentionally receives more than
the cap unless it contains one indivisible upload unit: a single archive, or a
single archive plus its sidecar. Because a sidecar is treated as part of that
upload unit, a primary+sidecar pair can make a part roughly 2x the configured
cap when the cap is smaller than the pair. With `--sidecar-max 0` the cap applies
to individual archives directly. Archive file sizes can exceed the source group
cap slightly because compression headers exist, and incompressible small files
can compress poorly; the group cap is on source bytes.

### Upload hook

```bash
treecrypt encrypt \
  --keyfile /secure/offline/tree.key \
  --part-size 256M \
  --upload-jobs 2 \
  --upload-required \
  --upload-cmd 'rclone copy "$TREECRYPT_MANIFEST" remote:tree-parts' \
  ~/Data ~/Data.treecrypt
```

Each ready part gets `.treecrypt/parts/part-NNNNNN.json` with only encrypted
paths, sizes, and SHA-256 values. The command runs asynchronously while
encryption continues. Available environment variables:

- `TREECRYPT_MANIFEST` — absolute manifest path
- `TREECRYPT_PART` — part number
- `TREECRYPT_ROOT` — encrypted tree root
- `TREECRYPT_DB` — vault database path

`{manifest}` in the command is replaced by a shell-quoted manifest path. Upload
commands are user-supplied shell commands; do not feed them untrusted text.

## In-place encryption

```bash
treecrypt encrypt --keyfile /secure/offline/tree.key --in-place ~/Data
```

Order of operations per directory: hash source files, create and test the
archive, commit its database record, delete/shred the source file, then rename
directories bottom-up. The root directory itself keeps its name and contains
`.treecrypt/`. Symlinks and special files cause in-place mode to refuse before
modifying anything. `--shred` is best-effort only; SSD wear-levelling and
journaling mean it cannot guarantee physical erasure.

In-place encryption is not crash-atomic across directory renames. Keep the
original backed up until verification and a test decrypt succeed. Full-copy
mode is the safe default.

## Incremental and automatic encryption

```bash
# Add new/changed files to an existing copy vault.
treecrypt encrypt --keyfile /secure/offline/tree.key --incremental ~/Data ~/Data.treecrypt

# Headless auto-encryption (also the Windows mode), key stored outside the tree.
treecrypt watch --auto-key --interval 30 --settle-seconds 5 ~/Data ~/Data.treecrypt
```

Incremental mode compares current file size and mtime with the latest database
entry, then encrypts new versions. Old archives are retained as history; old
entries are marked superseded. Deletions and original-directory renames are not
propagated as tombstones. `watch` is copy-only. `--settle-seconds` avoids
capturing files still being written.

Windows uses the same CLI/library (`--auto-key` or `--keyfile`); the Qt GUI is
not built on Windows by design.

## Library integration

Install or link `TreeCrypt::core`. Public headers are in
`include/treecrypt/treecrypt.h`. The library creates and owns the SQLite vault
database.

```cpp
#include <treecrypt/treecrypt.h>

auto key = treecrypt::loadKeyFile("/secure/offline/tree.key");
std::string error;
auto vault = treecrypt::Vault::createWithKey(
    treecrypt::conventionalDatabasePath("/backup/vault"), *key, &error);

treecrypt::EncryptOptions options;
options.solo_threshold = 20ull * treecrypt::kMiB;
options.group_limit    = 20ull * treecrypt::kMiB;
options.part_max_bytes = 256ull * treecrypt::kMiB;
options.sidecar_max_bytes = 200ull * treecrypt::kMiB;

auto result = treecrypt::encryptTree(
    *vault, "/data", "/backup/vault", options,
    [](const treecrypt::Progress& p) { return true; },
    [](const treecrypt::PartInfo& part) {
        // Hand part.manifest to your uploader asynchronously.
    },
    &error);

auto restored = treecrypt::decryptAll(*vault, "/restore");
```

`examples/embed.cpp` is a buildable end-to-end integration sample. See
`treecrypt/treecrypt.h` for `Vault`, `MasterKey`, `EncryptOptions`,
`DecryptOptions`, `listFiles`, `searchFiles`, `findFile`, `decryptPaths`,
`verifyAll`, and key-file helpers.

Key API properties:

- `Vault` instances are not thread-safe; use one per thread. The library does
  not open a global connection.
- `ProgressFn` returns `false` to cancel cleanly (already committed work stays
  committed).
- `PartFn` fires after the manifest and SQLite part row are durable. A host can
  upload asynchronously but must not block indefinitely.
- Callbacks execute on the calling thread.

## Database & naming design

Tables: `meta`, `dirs`, `archives`, `entries`, `parts`.

- Original directory/file name components are XChaCha20-Poly1305 blobs with
  domain-separated associated data.
- Exact path lookup uses a keyed BLAKE2b fingerprint derived from the master key;
  a case-folded fingerprint is also stored. The key is never stored in SQLite.
- Archive passwords are XChaCha20-Poly1305 blobs bound to the archive name.
- Encrypted tree directory and archive names are independent random strings.
- Archive member names are inside 7z encrypted headers (`-mhe=on`), not in the
  database or manifests in plaintext.
- Part manifests contain only encrypted paths, hashes, sizes, and part metadata.

## Build details

Linux GUI:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTREECRYPT_BUILD_GUI=ON
cmake --build build -j
```

Windows (headless, vcpkg example):

```powershell
vcpkg install libsodium sqlite3
cmake -S . -B build -G Ninja ^
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake ^
  -DVCPKG_TARGET_TRIPLET=x64-windows ^
  -DTREECRYPT_BUILD_GUI=OFF ^
  -DTREECRYPT_BUILD_TESTS=ON
cmake --build build --config Release
```

Cross-build from Linux (LLVM-MinGW, static libsodium and SQLite):

```bash
MINGW_PREFIX=/path/to/llvm-mingw \
SODIUM_PREFIX=/path/to/libsodium-mingw \
SQLITE_AMALGAMATION=/path/to/sqlite-amalgamation \
./scripts/build-windows-cli.sh
```

Windows builds never compile the GUI. `7zr.exe`/`7z.exe` is found next to the
executable, on `PATH`, or via `--7z`. The packaged `dist/windows` directory
includes 7zr.exe and its license.

## Security notes, limitations, and recovery

See [SECURITY.md](SECURITY.md) for the threat model and cryptographic details.

Highlights:

- This is encryption at rest for storage/remote systems, not protection against
  a compromised host or malware running as the same user.
- 7-Zip receives the random archive password as an argv value. A local process
  running as the same user could observe it while 7z runs. Archive passwords are
  random and per-archive; the database master key is never passed to 7z.
- Metadata such as file sizes, mtimes, counts, part boundaries, and number of
  archives is not hidden. Original names are hidden. Destination root name and
  the `.treecrypt` directory are visible; in-place mode leaves the source root
  name.
- Sidecars are encrypted duplicates, not plaintext copies; they increase storage
  but do not reduce confidentiality.
- Auto-key/raw key files are not passphrase-protected. Keep them outside the
  encrypted tree and protect the filesystem/account. Use a passphrase vault when
  the key must not sit next to the data.
- If both primary and sidecar are corrupted, decryption of that archive can
  fail even though the database survives. Keep backups.
- Back up `.treecrypt/treecrypt.db`, the key/passphrase, and the encrypted tree.
  A manifest is not enough to recover: archive passwords are in the DB.
- The lookup database is field-encrypted, not a fully encrypted SQLite page
  store; sizes and structural metadata remain visible.

## Tests

The test suite covers AEAD/KDF/path fingerprints, name obfuscation and archive
header secrecy, grouping and sidecar rules, part callbacks, full round-trip,
selective lookup/decrypt, tamper→sidecar fallback, incremental updates,
in-place mode, symlink refusal, passphrase unlock, empty files/directories, and
key-file permission enforcement.

```bash
ctest --test-dir build --output-on-failure
```

## License

MIT. See [LICENSE](LICENSE).
