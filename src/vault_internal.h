#pragma once

#include <sqlite3.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "crypto.h"
#include "treecrypt/treecrypt.h"

namespace treecrypt {

class Stmt {
public:
    Stmt(sqlite3* db, const char* sql);
    ~Stmt();
    Stmt(Stmt&& other) noexcept;
    Stmt& operator=(Stmt&&) = delete;
    Stmt(const Stmt&) = delete;

    sqlite3_stmt* get() const { return stmt_; }
    void bind(int index, int64_t value);
    void bind(int index, int value) { bind(index, static_cast<int64_t>(value)); }
    void bind(int index, const std::string& value);
    void bind(int index, const std::vector<uint8_t>& value);
    void bindNull(int index);
    bool step();   // true = row available, false = done
    void run();    // step once, require DONE
    int columnInt(int column) const;
    int64_t columnInt64(int column) const;
    std::string columnText(int column) const;
    std::vector<uint8_t> columnBlob(int column) const;
    bool columnIsNull(int column) const;

private:
    sqlite3* db_ = nullptr;
    sqlite3_stmt* stmt_ = nullptr;
};

struct DirRow {
    int64_t id = 0;
    int64_t parent_id = 0;
    std::string enc_name;
    std::string name;
    std::string rel_path;
    std::string enc_rel_path;
    std::vector<uint8_t> name_blob;
    uint32_t mode = 0;
    int64_t mtime_ns = 0;
};

struct ArchiveRow {
    int64_t id = 0;
    int64_t dir_id = 0;
    std::string enc_name;
    std::string sidecar_name;
    std::vector<uint8_t> password_blob;
    uint64_t size = 0;
    uint64_t sidecar_size = 0;
    uint64_t source_bytes = 0;
    uint32_t entry_count = 0;
    int part = 0;
    std::array<uint8_t, 32> sha256{};
    std::array<uint8_t, 32> sidecar_sha256{};
    bool verified = false;
    bool sidecar_verified = false;
    int64_t created_ns = 0;
};

struct PartRow {
    int seq = 0;
    std::string status;
    uint64_t archive_bytes = 0;
    uint64_t source_bytes = 0;
    uint32_t archive_count = 0;
    std::string manifest;
    int64_t created_ns = 0;
    int64_t completed_ns = 0;
};

struct Vault::Impl {
    fs::path db_path;
    sqlite3* db = nullptr;
    bool unlocked = false;
    bool key_mlocked = false;
    KeyMode key_mode = KeyMode::Passphrase;
    KdfParams kdf{};
    std::array<uint8_t, crypto::kKeyBytes> master{};
    std::array<uint8_t, crypto::kKeyBytes> path_key{};

    Impl() = default;
    ~Impl();

    void checkUnlocked() const;
    void exec(const std::string& sql);
    void begin();
    void commit();
    void rollback();
    void setMetaText(const std::string& key, const std::string& value);
    void setMetaBlob(const std::string& key, const std::vector<uint8_t>& value);
    std::string getMetaText(const std::string& key) const;
    std::vector<uint8_t> getMetaBlob(const std::string& key) const;

    std::vector<uint8_t> encryptString(const std::string& value, const std::string& ad) const;
    std::string decryptString(const std::vector<uint8_t>& blob, const std::string& ad) const;

    std::array<uint8_t, 32> indexOf(const std::string& rel_path) const;
    std::array<uint8_t, 32> foldIndexOf(const std::string& rel_path) const;

    int64_t insertDir(
        int64_t parent_id,
        const std::string& enc_name,
        const std::string& orig_name,
        const std::string& rel_path,
        uint32_t mode,
        int64_t mtime_ns);
    std::optional<DirRow> dirByPath(const std::string& rel_path) const;
    std::vector<DirRow> allDirs() const;

    int64_t insertArchive(
        int64_t dir_id,
        const std::string& enc_name,
        const std::string& password,
        uint64_t size,
        const std::array<uint8_t, 32>& sha256,
        uint64_t source_bytes,
        uint32_t entry_count,
        int part_seq,
        int64_t created_ns);
    int64_t insertEntry(
        int64_t archive_id,
        int64_t dir_id,
        const std::string& orig_name,
        const std::string& rel_path,
        uint64_t size,
        int64_t mtime_ns,
        uint32_t mode,
        const std::array<uint8_t, 32>& sha256,
        bool superseded);
    void setArchiveSidecar(
        int64_t archive_id,
        const std::string& sidecar_name,
        uint64_t size,
        const std::array<uint8_t, 32>& sha256);
    void setArchiveVerified(int64_t archive_id, bool primary, bool sidecar);
    void supersedePath(const std::string& rel_path);
    void setEntryCurrent(int64_t entry_id);

    std::optional<ArchiveRow> archiveById(int64_t archive_id) const;
    std::vector<ArchiveRow> allArchives() const;
    std::vector<ArchiveRow> archivesForPart(int part_seq) const;
    std::string passwordForArchive(int64_t archive_id) const;

    void ensurePart(int seq, int64_t created_ns);
    void addPartStats(int seq, uint64_t archive_bytes, uint64_t source_bytes, uint32_t archive_count);
    void setPartReady(int seq, const std::string& manifest, int64_t completed_ns);
    std::vector<PartRow> allParts() const;

    void prepareKey(const std::array<uint8_t, crypto::kKeyBytes>& key);
    void wipeKeys();
    void initSchema();
    void insertRootDir();
};

} // namespace treecrypt
