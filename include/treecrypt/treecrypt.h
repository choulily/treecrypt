// treecrypt - encrypted, chunked, lookup-able folder-tree vaults.
//
// Public integration API. Link against treecrypt_core. The library owns and
// maintains its SQLite lookup database; callers only deal with paths, keys and
// callbacks. See README.md for the threat model and operational notes.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace treecrypt {

namespace fs = std::filesystem;

inline constexpr uint64_t kMiB = 1024ull * 1024ull;

// ---------------------------------------------------------------------------
// Format / constants
// ---------------------------------------------------------------------------

const char* versionString();
constexpr int kFormatVersion = 1;

struct KdfParams {
    // Argon2id cost. The salt is ignored on open and filled by the library
    // when a vault is created.
    uint64_t ops = 3;
    uint64_t mem_bytes = 256ull * kMiB;
    std::array<uint8_t, 16> salt{};
};

enum class KeyMode { Passphrase, RawKey };
const char* keyModeName(KeyMode mode);

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

// An opaque 256-bit master key. This is the only key users of the library need
// to preserve. Archive passwords are random and wrapped by this key inside the
// vault database.
class MasterKey {
public:
    static MasterKey generate();

    // Exactly 32 bytes. Returns nullopt on invalid input.
    static std::optional<MasterKey> fromRaw(
        const std::vector<uint8_t>& raw,
        std::string* error = nullptr);

    MasterKey(MasterKey&&) noexcept;
    MasterKey& operator=(MasterKey&&) noexcept;
    ~MasterKey();

    MasterKey(const MasterKey&) = delete;
    MasterKey& operator=(const MasterKey&) = delete;

private:
    struct Impl;
    explicit MasterKey(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;

    friend class Vault;
    friend bool saveKeyFile(const fs::path&, const MasterKey&, std::string*);
    friend std::optional<MasterKey> loadKeyFile(const fs::path&, std::string*);
};

// Raw key files contain exactly 32 bytes and are created with mode 0600.
// They are intentionally not passphrase-protected: use a passphrase vault when
// at-rest key protection is required. Never place a key file inside the
// encrypted tree.
bool saveKeyFile(const fs::path& path, const MasterKey& key, std::string* error = nullptr);
std::optional<MasterKey> loadKeyFile(const fs::path& path, std::string* error = nullptr);

// ---------------------------------------------------------------------------
// Vault database
// ---------------------------------------------------------------------------

struct DirInfo {
    int64_t id = 0;
    int64_t parent_id = 0;
    std::string name;              // decrypted original directory component
    std::string rel_path;          // decrypted path relative to source root, '/' separated
    std::string encrypted_rel_path;// gibberish path relative to encrypted root
    int64_t mtime_ns = 0;
    uint32_t mode = 0;
};

struct FileInfo {
    int64_t id = 0;
    int64_t dir_id = 0;
    int64_t archive_id = 0;
    std::string name;              // decrypted original base name
    std::string rel_path;          // decrypted path relative to source root
    uint64_t size = 0;
    int64_t mtime_ns = 0;
    uint32_t mode = 0;
    std::array<uint8_t, 32> sha256{};
    std::string archive_rel_path;// encrypted primary archive path
    std::string sidecar_rel_path;// encrypted sidecar path, empty if none
    int part = 0;
    bool archive_verified = false;
    bool has_sidecar = false;
};

struct ArchiveInfo {
    int64_t id = 0;
    int64_t dir_id = 0;
    int part = 0;
    std::string encrypted_rel_path;
    std::string sidecar_rel_path;
    uint64_t archive_size = 0;
    uint64_t sidecar_size = 0;
    uint64_t source_bytes = 0;
    uint32_t entry_count = 0;
    std::array<uint8_t, 32> sha256{};
    std::array<uint8_t, 32> sidecar_sha256{};
    bool verified = false;
    bool sidecar_verified = false;
    bool has_sidecar = false;
    int64_t created_ns = 0;
};

struct PartInfo {
    int seq = 0;
    std::string status;            // building|ready|uploaded|failed
    uint64_t archive_bytes = 0;
    uint64_t source_bytes = 0;
    uint32_t archive_count = 0;
    fs::path manifest;
    int64_t created_ns = 0;
    int64_t completed_ns = 0;
};

struct DirNode {
    DirInfo info;
    std::vector<DirNode> children;
    std::vector<FileInfo> files;
};

// A vault is one SQLite database plus one unlocked master key. Create it for a
// new tree, or open+unlock it for lookups and decryption. Instances are not
// thread-safe; use one instance per thread.
class Vault {
public:
    static std::unique_ptr<Vault> createWithPassphrase(
        const fs::path& db_path,
        const std::string& passphrase,
        const KdfParams& params = KdfParams{},
        std::string* error = nullptr);

    static std::unique_ptr<Vault> createWithKey(
        const fs::path& db_path,
        const MasterKey& key,
        std::string* error = nullptr);

    static std::unique_ptr<Vault> open(const fs::path& db_path, std::string* error = nullptr);

    Vault(Vault&&) noexcept;
    Vault& operator=(Vault&&) noexcept;
    ~Vault();

    Vault(const Vault&) = delete;
    Vault& operator=(const Vault&) = delete;

    bool unlock(const std::string& passphrase, std::string* error = nullptr);
    bool unlockWithKey(const MasterKey& key, std::string* error = nullptr);
    bool isUnlocked() const;
    KeyMode keyMode() const;
    KdfParams kdfParams() const;
    fs::path dbPath() const;
    fs::path encryptedRoot() const;

    std::vector<DirInfo> listDirs() const;
    std::vector<FileInfo> listFiles() const;
    std::vector<ArchiveInfo> listArchives() const;
    std::vector<PartInfo> listParts() const;
    std::optional<FileInfo> findFile(const std::string& rel_path) const;
    std::optional<DirInfo> findDir(const std::string& rel_path) const;
    std::vector<FileInfo> searchFiles(const std::string& needle, size_t limit = 10000) const;
    DirNode tree() const;

    uint64_t fileCount() const;
    uint64_t archiveCount() const;
    uint64_t encryptedBytes() const;

    // Opaque internal state. Public so internal implementation units can name
    // it; it is not usable without the private database/key helpers.
    struct Impl;

private:
    std::unique_ptr<Impl> impl_;

    explicit Vault(std::unique_ptr<Impl> impl);

    friend class Encryptor;
    friend class Decryptor;
    friend class Verifier;
    friend class Lookup;
    friend struct VaultInternals;
};

// Helpers around the conventional layout <root>/.treecrypt/treecrypt.db.
fs::path conventionalDatabasePath(const fs::path& encrypted_root);
std::optional<fs::path> databasePathForRoot(const fs::path& root_or_db);

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

enum class EncryptMode { Copy, InPlace };

struct EncryptOptions {
    EncryptMode mode = EncryptMode::Copy;

    // Files >= this size get a private archive. Other files are packed into
    // archives whose *source* bytes do not exceed group_limit. Both are per
    // source directory, so an archive never mixes unrelated branches.
    uint64_t solo_threshold = 20ull * kMiB;
    uint64_t group_limit = 20ull * kMiB;

    // Completed archive bytes are accumulated into parts. A part is never
    // enlarged past this limit unless it contains a single larger archive.
    // 0 disables part splitting (one part at the end).
    uint64_t part_max_bytes = 512ull * kMiB;

    // For every encrypted archive whose file size is <= this value, place a
    // separately named, independently password-protected copy alongside it.
    // These copies are byte-identical encrypted archives (the same random
    // archive password is wrapped in the vault DB). 0 disables sidecars.
    uint64_t sidecar_max_bytes = 200ull * kMiB;

    bool verify_archives = true;  // run `7z t` before committing a DB row
    bool incremental = false;     // only encrypt new/changed files (watch mode)
    int compression_level = 5;    // 0..9
    int threads = 0;              // 0 = 7z default
    std::string seven_zip;        // empty = locate automatically
    bool overwrite_output = false;// allow a non-empty destination root
    bool shred_source = false;    // in-place: best-effort overwrite before unlink

    // Incremental safety: files modified less than this many seconds ago are
    // left for a later cycle. 0 disables the check.
    int settle_seconds = 0;
};

enum class Phase {
    Scanning,
    Hashing,
    Archiving,
    WritingDatabase,
    PartReady,
    Decrypting,
    Verifying,
    Finished
};

struct Progress {
    Phase phase = Phase::Scanning;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    uint64_t files_done = 0;
    uint64_t files_total = 0;
    std::string current;
};

// Return false to request a clean abort.
using ProgressFn = std::function<bool(const Progress&)>;
using PartFn = std::function<void(const PartInfo&)>;

struct EncryptResult {
    bool ok = false;
    std::string error;
    fs::path db_path;
    uint64_t files = 0;
    uint64_t archives = 0;
    uint64_t sidecars = 0;
    uint64_t source_bytes = 0;
    uint64_t archive_bytes = 0;
    int parts = 0;
    std::vector<std::string> warnings;
};

// The vault must be unlocked and already associated with
// <encrypted_root>/.treecrypt/treecrypt.db (or <source>/.treecrypt for
// in-place mode). For a normal run the vault must be empty; with
// options.incremental == true existing directories are reused and only
// changed/new files are added.
EncryptResult encryptTree(
    Vault& vault,
    const fs::path& source,
    const fs::path& encrypted_root,
    const EncryptOptions& options = {},
    const ProgressFn& progress = {},
    const PartFn& on_part = {},
    std::string* error = nullptr);

// ---------------------------------------------------------------------------
// Decryption / verification
// ---------------------------------------------------------------------------

struct DecryptOptions {
    bool verify = true;        // verify archive + extracted file hashes
    bool use_sidecar = true;   // fall back to the sidecar if the primary fails
    bool overwrite = false;
    bool restore_times = true;
    std::string seven_zip;
};

struct DecryptResult {
    bool ok = false;
    std::string error;
    uint64_t files = 0;
    uint64_t bytes = 0;
    std::vector<std::string> failures;
    std::vector<std::string> warnings;
};

DecryptResult decryptPaths(
    Vault& vault,
    const std::vector<std::string>& rel_paths,
    const fs::path& output_root,
    const DecryptOptions& options = {},
    const ProgressFn& progress = {},
    std::string* error = nullptr);

DecryptResult decryptAll(
    Vault& vault,
    const fs::path& output_root,
    const DecryptOptions& options = {},
    const ProgressFn& progress = {},
    std::string* error = nullptr);

struct VerifyResult {
    bool ok = false;
    std::string error;
    uint64_t checked = 0;
    uint64_t failed = 0;
    std::vector<std::string> errors;
};

VerifyResult verifyAll(
    Vault& vault,
    const ProgressFn& progress = {},
    std::string* error = nullptr);

// Verifies selected encrypted archive paths (as returned by listArchives()).
VerifyResult verifyArchives(
    Vault& vault,
    const std::vector<std::string>& archive_rel_paths,
    const ProgressFn& progress = {},
    std::string* error = nullptr);

// Locate (and optionally validate) the 7-Zip executable the library will use.
std::optional<fs::path> findSevenZip(const std::string& explicit_path = {});
bool isSevenZipUsable(const fs::path& exe, std::string* version = nullptr);

// Simple path helpers useful to integrating applications.
std::string pathToUtf8(const fs::path& path);
fs::path pathFromUtf8(const std::string& text);
std::string formatBytes(uint64_t bytes);

} // namespace treecrypt
