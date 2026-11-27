# TreeCrypt security notes

## Threat model

TreeCrypt is designed to protect file contents and original names **at rest**,
including on untrusted storage or an untrusted upload target, when the attacker
does not control the running host or the user account processing the tree.

It does not protect against:

- malware, root, debuggers, or another process running as the same user while
  TreeCrypt is unlocked;
- an attacker who obtains both the vault database and its master key/passphrase;
- traffic analysis of sizes, timestamps, counts, part boundaries, or upload
  timing;
- data remanence after in-place deletion on SSDs, copy-on-write filesystems,
  journaling filesystems, snapshots, or backups.

## Cryptographic construction

| Purpose | Primitive |
|---|---|
| Master-key KDF | Argon2id via libsodium `crypto_pwhash`, default 256 MiB, 3 ops, 16-byte random salt |
| Metadata encryption | XChaCha20-Poly1305 (libsodium `crypto_aead_xchacha20poly1305_ietf`), random 24-byte nonce per value |
| Path fingerprints | Keyed BLAKE2b with a domain-separated subkey derived from the 256-bit master key |
| Archive passwords | 48 characters from `[a-z0-9]` generated with libsodium RNG, unique/random per archive |
| Archive encryption | 7-Zip 7z/AES-256 with `-mhe=on` encrypted headers |
| Hashes | SHA-256 for archive and source/extracted file integrity |
| Raw key files | Exactly 32 random bytes, created mode 0600; open group/world permissions are refused |

Each encrypted database value has its own nonce and associated-data domain. The
master key is held in locked memory best-effort (`sodium_mlock`) and zeroed on
vault destruction. The master key is never written to the database and never
passed to 7-Zip.

Archive password blobs use associated data derived from the randomly generated
archive filename. Directory/file name blobs use the parent directory or entry
directory ID. Encrypted paths and archive names are random strings, not
reversible encodings.

## What is and is not hidden

Hidden:

- file contents;
- original file and directory names, in archives, manifests, and the database;
- archive member names (7z header encryption);
- per-archive passwords (AEAD under the master key);
- original path lookup relation (keyed fingerprint, not a plaintext index).

Visible:

- the existence and shape of the tree, directory count, file count per
  directory and archive, file sizes, mtimes, modes, part sizes, archive sizes,
  database size;
- the destination root name and `.treecrypt` metadata directory (in-place mode
  also leaves the source root directory name);
- part manifest existence and the number/order of parts;
- sidecar relationship: the sidecar is a byte-identical encrypted archive with a
  different random filename. It does not add a plaintext exposure, but doubles
  storage for archives at/below the threshold;
- the `treecrypt` schema table names and SQLite structure. The database is
  field-encrypted, not SQLCipher/page-encrypted.

## Sidecar copies

The 200 MiB default produces an encrypted copy of small archives alongside the
primary. The copy has its own random filename and is byte-identical; it uses the
same random archive password recorded by the vault. It exists for redundancy and
operational convenience, not to weaken access control. Disable with
`--sidecar-max 0` / `--no-sidecar`.

An earlier request considered password-free sidecars; TreeCrypt does **not**
produce them. A password-free copy would defeat file-name and content
confidentiality.

## Key handling

- Passphrases must never be passed as command-line arguments. Use an interactive
  prompt, `--passphrase-file` with mode 0600 on POSIX, or `--passphrase-env`.
- Raw key files contain 32 unencrypted bytes. They are checked for mode 0600 on
  POSIX. On Windows TreeCrypt relies on account ACLs; protect the key with the
  Windows account, EFS/BitLocker, or a passphrase vault.
- `--auto-key` stores the raw key at:
  - Linux: `$XDG_CONFIG_HOME/treecrypt/auto.key` (or `~/.config/treecrypt/auto.key`)
  - Windows: `%APPDATA%\treecrypt\auto.key`
  It refuses to use a key path inside the source or encrypted tree.
- Key material is unrecoverable if lost. There is no backdoor and no escrow.

## Process and temporary files

- 7-Zip is invoked without a shell. Arguments are passed as an argv vector.
- 7-Zip requires the password as a `-p<value>` argument. A local process with
  permission to inspect the same user's process table could observe it for the
  duration of a 7z operation. Archive passwords are random, per-archive, and
  only useful for that archive; the vault master key never appears in argv.
  This is an acknowledged local same-user limitation.
- Child process stdout/stderr is captured to a temporary file and deleted; it
  can contain original filenames on a failed 7z operation but is not copied to
  the database or manifests.
- Archive temporary files and sidecar temporary files carry random names and are
  removed on failure.
- Decryption extracts an archive into a random temporary directory under the
  chosen output root, verifies size and SHA-256 of selected files, refuses
  symlinks/special entries, and moves verified files into place.

## Output-path safety

Decrypted relative paths and encrypted archive paths are validated component by
component. The decryptor rejects `.`/`..`, separators inside components, NUL
bytes, and Windows-reserved names (on Windows). It also refuses to write through
symlinked parent components and refuses to overwrite an existing symlink.
Archive paths are resolved under the encrypted root; manifests contain no path
that escapes it.

## Archive correctness and crash behavior

- Source files are hashed before archiving and stat-checked before/after.
- Created archives are tested with `7z t` and listed to ensure every expected
  member is present; archive SHA-256 and per-file SHA-256 are recorded.
- Database records are committed only after archive creation and verification.
  In in-place mode source files are deleted only after that commit.
- Full-copy mode is crash-safe in the sense that source data is never modified;
  partial output can be inspected or removed. A partially written archive that
  was not committed is an orphan and is not referenced by the database.
- In-place mode can leave a partially processed tree if the machine crashes
  during directory renames. Keep a backup until verification succeeds.
- Incremental mode retains superseded archives as history; deleted source files
  are not tombstoned. Restoring all files reconstructs the latest known versions,
  not a deletion history.

## Verification and sidecar fallback

`treecrypt verify`/`verifyAll` checks both primary and sidecar files against
stored SHA-256 and runs a full 7z integrity test. Decryption checks the selected
archive's SHA-256 before extraction by default, then verifies every extracted
file's SHA-256 before installing it. If a primary archive is missing/corrupt and
a sidecar exists, the sidecar is tried. A sidecar is identical ciphertext, so the
sidecar cannot repair content that was already corrupt before copying.

## SQLite

Prepared statements are used throughout. Schema SQL is static. The database file
is chmod 0600 on POSIX and its `.treecrypt` directory is chmod 0700; WAL/SHM
files are protected by the directory. SQLite `synchronous=FULL` and WAL mode are
used. The database itself is field-encrypted; it does not hide structural
metadata listed above. A malicious actor who can write the database without the
master key cannot forge authenticated names/passwords, but can cause denial of
service or corrupt structural rows.

## Reporting

Security issues should be reported privately to the maintainer rather than
opened as public issues. Include the TreeCrypt version, platform, build
configuration, and a minimal reproducer.
