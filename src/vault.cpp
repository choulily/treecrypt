#include "treecrypt/treecrypt.h"

#include <sodium.h>
#include <sqlite3.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <unordered_map>

#include "crypto.h"
#include "util.h"
#include "vault_internal.h"

#ifdef _WIN32
#  include <sys/stat.h>
#else
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace treecrypt {

namespace fs = std::filesystem;

struct VaultInternals {
    static std::unique_ptr<Vault> make(std::unique_ptr<Vault::Impl> impl) {
        return std::unique_ptr<Vault>(new Vault(std::move(impl)));
    }
};

namespace {
constexpr const char* kMasterCheckPlain = "treecrypt-master-check-v1";
constexpr const char* kMasterCheckAd = "treecrypt/master-check/v1";

void sqliteCheck(int rc, sqlite3* db, const char* what) {
    if (rc == SQLITE_OK || rc == SQLITE_DONE || rc == SQLITE_ROW) return;
    std::string message = what;
    if (db) message += ": " + std::string(sqlite3_errmsg(db));
    util::throwError(message);
}

std::optional<fs::path> resolveDbPath(const fs::path& root_or_db) {
    std::error_code ec;
    if (fs::is_regular_file(root_or_db, ec)) return fs::absolute(root_or_db, ec);
    if (!fs::is_directory(root_or_db, ec)) return std::nullopt;
    const auto direct = root_or_db / ".treecrypt" / "treecrypt.db";
    if (fs::is_regular_file(direct, ec)) return fs::absolute(direct, ec);
    if (root_or_db.filename() == ".treecrypt") {
        const auto inside = root_or_db / "treecrypt.db";
        if (fs::is_regular_file(inside, ec)) return fs::absolute(inside, ec);
    }
    const auto flat = root_or_db / "treecrypt.db";
    if (fs::is_regular_file(flat, ec)) return fs::absolute(flat, ec);
    return std::nullopt;
}

bool verifyMasterCheck(
    const std::array<uint8_t, crypto::kKeyBytes>& key,
    const std::vector<uint8_t>& blob) {
    std::string plain;
    if (!crypto::open(key, blob, kMasterCheckAd, &plain)) return false;
    if (plain.size() != std::strlen(kMasterCheckPlain)) return false;
    return sodium_memcmp(plain.data(), kMasterCheckPlain, plain.size()) == 0;
}

void applyDatabasePragmas(sqlite3* db) {
    sqlite3_busy_timeout(db, 15000);
    char* err = nullptr;
    sqlite3_exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    err = nullptr;
    sqlite3_exec(db, "PRAGMA synchronous=FULL;", nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    err = nullptr;
    sqlite3_exec(db, "PRAGMA foreign_keys=ON;", nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    err = nullptr;
    sqlite3_exec(db, "PRAGMA secure_delete=FAST;", nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
}

fs::path absoluteNewDbPath(const fs::path& db_path) {
    std::error_code ec;
    fs::path parent = db_path.parent_path();
    if (parent.empty()) parent = fs::current_path(ec);
    fs::path filename = db_path.filename();
    util::ensureDirectory(parent, true);
    fs::path canonical = util::weaklyCanonical(parent) / filename;
    return canonical;
}

void secureDatabasePermissions(const fs::path& db_path) {
#ifndef _WIN32
    ::chmod(db_path.c_str(), 0600);
    const std::string base = db_path.string();
    ::chmod((base + "-wal").c_str(), 0600);
    ::chmod((base + "-shm").c_str(), 0600);
    fs::path parent = db_path.parent_path();
    if (parent.filename() == ".treecrypt") {
        std::error_code ec;
        fs::path root = parent.parent_path();
        if (!root.empty()) ::chmod(parent.c_str(), 0700);
    }
#else
    (void)db_path;
#endif
}

std::unique_ptr<Vault> createVaultImpl(
    const fs::path& db_path,
    const std::array<uint8_t, crypto::kKeyBytes>& key,
    KeyMode mode,
    const KdfParams& kdf,
    std::string* error) {
    fs::path final_path;
    sqlite3* db = nullptr;
    try {
        final_path = absoluteNewDbPath(db_path);
        std::error_code ec;
        if (fs::exists(final_path, ec)) util::throwError("vault database already exists: " + util::pathToUtf8(final_path));
        const int rc = sqlite3_open_v2(
            util::pathToUtf8(final_path).c_str(), &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nullptr);
        if (rc != SQLITE_OK) {
            std::string msg = db ? sqlite3_errmsg(db) : "cannot open database";
            if (db) sqlite3_close(db);
            db = nullptr;
            util::throwError("cannot create vault database: " + msg);
        }
        auto impl = std::make_unique<Vault::Impl>();
        impl->db_path = final_path;
        impl->db = db;
        db = nullptr;
        applyDatabasePragmas(impl->db);
        impl->key_mode = mode;
        impl->kdf = kdf;
        impl->prepareKey(key);
        impl->initSchema();

        impl->setMetaText("format", "treecrypt");
        impl->setMetaText("format_version", std::to_string(kFormatVersion));
        impl->setMetaText("created_ns", std::to_string(util::nowNs()));
        impl->setMetaText("app_version", versionString());
        impl->setMetaText("kdf", mode == KeyMode::Passphrase ? "argon2id13" : "rawkey");
        impl->setMetaText("kdf_ops", std::to_string(mode == KeyMode::Passphrase ? kdf.ops : 0));
        impl->setMetaText(
            "kdf_mem", std::to_string(mode == KeyMode::Passphrase ? kdf.mem_bytes : 0));
        impl->setMetaText(
            "kdf_salt",
            mode == KeyMode::Passphrase ? util::toHex(kdf.salt.data(), kdf.salt.size()) : "");
        const auto check = crypto::seal(impl->master, kMasterCheckPlain, kMasterCheckAd);
        impl->setMetaBlob("master_check", check);
        impl->insertRootDir();
        secureDatabasePermissions(final_path);
        db = nullptr; // owned by impl now
        return VaultInternals::make(std::move(impl));
    } catch (const std::exception& ex) {
        if (db) sqlite3_close(db);
        if (!final_path.empty()) {
            std::error_code ec;
            fs::remove(final_path, ec);
            fs::remove(final_path.string() + "-wal", ec);
            fs::remove(final_path.string() + "-shm", ec);
        }
        if (error) *error = ex.what();
        return nullptr;
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Stmt
// ---------------------------------------------------------------------------

Stmt::Stmt(sqlite3* db, const char* sql) : db_(db) {
    const int rc = sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr);
    if (rc != SQLITE_OK) sqliteCheck(rc, db, "SQLite prepare failed");
}

Stmt::~Stmt() {
    if (stmt_) sqlite3_finalize(stmt_);
}

Stmt::Stmt(Stmt&& other) noexcept : db_(other.db_), stmt_(other.stmt_) {
    other.db_ = nullptr;
    other.stmt_ = nullptr;
}

void Stmt::bind(int index, int64_t value) {
    sqliteCheck(sqlite3_bind_int64(stmt_, index, value), db_, "SQLite bind integer failed");
}

void Stmt::bind(int index, const std::string& value) {
    sqliteCheck(
        sqlite3_bind_text(stmt_, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT),
        db_, "SQLite bind text failed");
}

void Stmt::bind(int index, const std::vector<uint8_t>& value) {
    static const uint8_t empty = 0;
    const void* data = value.empty() ? static_cast<const void*>(&empty) : value.data();
    sqliteCheck(
        sqlite3_bind_blob(stmt_, index, data, static_cast<int>(value.size()), SQLITE_TRANSIENT), db_,
        "SQLite bind blob failed");
}

void Stmt::bindNull(int index) {
    sqliteCheck(sqlite3_bind_null(stmt_, index), db_, "SQLite bind null failed");
}

bool Stmt::step() {
    const int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    sqliteCheck(rc, db_, "SQLite step failed");
    return false;
}

void Stmt::run() {
    if (step()) util::throwError("SQLite statement unexpectedly returned a row");
}

int Stmt::columnInt(int column) const { return sqlite3_column_int(stmt_, column); }

int64_t Stmt::columnInt64(int column) const { return sqlite3_column_int64(stmt_, column); }

std::string Stmt::columnText(int column) const {
    const auto* text = sqlite3_column_text(stmt_, column);
    const int size = sqlite3_column_bytes(stmt_, column);
    if (!text) return {};
    return std::string(reinterpret_cast<const char*>(text), static_cast<size_t>(size));
}

std::vector<uint8_t> Stmt::columnBlob(int column) const {
    const void* data = sqlite3_column_blob(stmt_, column);
    const int size = sqlite3_column_bytes(stmt_, column);
    if (!data || size <= 0) return {};
    const auto* bytes = static_cast<const uint8_t*>(data);
    return std::vector<uint8_t>(bytes, bytes + size);
}

bool Stmt::columnIsNull(int column) const {
    return sqlite3_column_type(stmt_, column) == SQLITE_NULL;
}

// ---------------------------------------------------------------------------
// Vault::Impl
// ---------------------------------------------------------------------------

Vault::Impl::~Impl() {
    wipeKeys();
    if (db) {
        sqlite3_close(db);
        db = nullptr;
    }
}

void Vault::Impl::wipeKeys() {
    sodium_memzero(master.data(), master.size());
    sodium_memzero(path_key.data(), path_key.size());
    if (key_mlocked) {
#ifdef __linux__
        sodium_munlock(master.data(), master.size());
        sodium_munlock(path_key.data(), path_key.size());
#endif
        key_mlocked = false;
    }
    unlocked = false;
}

void Vault::Impl::prepareKey(const std::array<uint8_t, crypto::kKeyBytes>& key) {
    wipeKeys();
    master = key;
    path_key = crypto::derivePathIndexKey(master);
#ifdef __linux__
    if (sodium_mlock(master.data(), master.size()) == 0 &&
        sodium_mlock(path_key.data(), path_key.size()) == 0) {
        key_mlocked = true;
    }
#endif
    unlocked = true;
}

void Vault::Impl::checkUnlocked() const {
    if (!unlocked) util::throwError("vault is locked");
}

void Vault::Impl::exec(const std::string& sql) {
    char* error = nullptr;
    const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &error);
    if (rc != SQLITE_OK) {
        std::string message = error ? error : sqlite3_errmsg(db);
        if (error) sqlite3_free(error);
        util::throwError("SQLite error: " + message);
    }
}

void Vault::Impl::begin() { exec("BEGIN IMMEDIATE"); }
void Vault::Impl::commit() { exec("COMMIT"); }
void Vault::Impl::rollback() {
    char* error = nullptr;
    sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, &error);
    if (error) sqlite3_free(error);
}

void Vault::Impl::setMetaText(const std::string& key, const std::string& value) {
    Stmt stmt(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?1,?2)");
    stmt.bind(1, key);
    std::vector<uint8_t> bytes(value.begin(), value.end());
    stmt.bind(2, bytes);
    stmt.run();
}

void Vault::Impl::setMetaBlob(const std::string& key, const std::vector<uint8_t>& value) {
    Stmt stmt(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?1,?2)");
    stmt.bind(1, key);
    stmt.bind(2, value);
    stmt.run();
}

std::string Vault::Impl::getMetaText(const std::string& key) const {
    Stmt stmt(db, "SELECT value FROM meta WHERE key=?1");
    stmt.bind(1, key);
    if (!stmt.step()) util::throwError("vault metadata is missing: " + key);
    const auto bytes = stmt.columnBlob(0);
    return std::string(bytes.begin(), bytes.end());
}

std::vector<uint8_t> Vault::Impl::getMetaBlob(const std::string& key) const {
    Stmt stmt(db, "SELECT value FROM meta WHERE key=?1");
    stmt.bind(1, key);
    if (!stmt.step()) util::throwError("vault metadata is missing: " + key);
    return stmt.columnBlob(0);
}

std::vector<uint8_t> Vault::Impl::encryptString(
    const std::string& value,
    const std::string& ad) const {
    checkUnlocked();
    return crypto::seal(master, value, ad);
}

std::string Vault::Impl::decryptString(
    const std::vector<uint8_t>& blob,
    const std::string& ad) const {
    checkUnlocked();
    std::string out;
    if (!crypto::open(master, blob, ad, &out)) {
        util::throwError("authenticated metadata decryption failed (wrong keys or corrupted database)");
    }
    return out;
}

std::array<uint8_t, 32> Vault::Impl::indexOf(const std::string& rel_path) const {
    return crypto::pathIndex(path_key, rel_path);
}

std::array<uint8_t, 32> Vault::Impl::foldIndexOf(const std::string& rel_path) const {
    return crypto::foldedPathIndex(path_key, rel_path);
}

int64_t Vault::Impl::insertDir(
    int64_t parent_id,
    const std::string& enc_name,
    const std::string& orig_name,
    const std::string& rel_path,
    uint32_t mode,
    int64_t mtime_ns) {
    checkUnlocked();
    if (!util::isSafeComponent(orig_name)) util::throwError("unsafe source directory name");
    const auto name_blob = encryptString(orig_name, crypto::dirNameAssociatedData(parent_id));
    const auto path_index = indexOf(rel_path);
    const auto fold_index = foldIndexOf(rel_path);
    Stmt stmt(
        db,
        "INSERT INTO dirs(parent_id,enc_name,name_blob,path_index,path_index_fold,mode,mtime_ns) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7)");
    stmt.bind(1, parent_id);
    stmt.bind(2, enc_name);
    stmt.bind(3, name_blob);
    stmt.bind(4, std::vector<uint8_t>(path_index.begin(), path_index.end()));
    stmt.bind(5, std::vector<uint8_t>(fold_index.begin(), fold_index.end()));
    stmt.bind(6, static_cast<int64_t>(mode));
    stmt.bind(7, mtime_ns);
    stmt.run();
    return sqlite3_last_insert_rowid(db);
}

std::optional<DirRow> Vault::Impl::dirByPath(const std::string& rel_path) const {
    checkUnlocked();
    Stmt stmt(
        db,
        "SELECT id,parent_id,enc_name,name_blob,mode,mtime_ns FROM dirs WHERE path_index=?1");
    const auto index = indexOf(rel_path);
    stmt.bind(1, std::vector<uint8_t>(index.begin(), index.end()));
    if (!stmt.step()) return std::nullopt;
    DirRow row;
    row.id = stmt.columnInt64(0);
    row.parent_id = stmt.columnInt64(1);
    row.enc_name = stmt.columnText(2);
    row.name_blob = stmt.columnBlob(3);
    row.mode = static_cast<uint32_t>(stmt.columnInt64(4));
    row.mtime_ns = stmt.columnInt64(5);
    row.rel_path = rel_path;
    row.name = row.parent_id == 0 ? std::string() : decryptString(row.name_blob, crypto::dirNameAssociatedData(row.parent_id));
    Stmt chain(
        db,
        "WITH RECURSIVE up(id,parent_id,enc_name,depth) AS ("
        " SELECT id,parent_id,enc_name,0 FROM dirs WHERE id=?1"
        " UNION ALL"
        " SELECT d.id,d.parent_id,d.enc_name,up.depth+1 FROM dirs d JOIN up ON d.id=up.parent_id"
        ") SELECT enc_name FROM up ORDER BY depth DESC");
    chain.bind(1, row.id);
    std::string enc_rel;
    while (chain.step()) {
        const std::string piece = chain.columnText(0);
        if (piece.empty()) continue;
        if (!enc_rel.empty()) enc_rel.push_back('/');
        enc_rel += piece;
    }
    row.enc_rel_path = enc_rel;
    return row;
}

std::vector<DirRow> Vault::Impl::allDirs() const {
    checkUnlocked();
    Stmt stmt(
        db,
        "SELECT id,parent_id,enc_name,name_blob,mode,mtime_ns FROM dirs ORDER BY id ASC");
    struct Raw {
        int64_t id;
        int64_t parent_id;
        std::string enc_name;
        std::vector<uint8_t> name_blob;
        uint32_t mode;
        int64_t mtime_ns;
    };
    std::map<int64_t, Raw> raw;
    while (stmt.step()) {
        Raw item;
        item.id = stmt.columnInt64(0);
        item.parent_id = stmt.columnInt64(1);
        item.enc_name = stmt.columnText(2);
        item.name_blob = stmt.columnBlob(3);
        item.mode = static_cast<uint32_t>(stmt.columnInt64(4));
        item.mtime_ns = stmt.columnInt64(5);
        raw[item.id] = std::move(item);
    }
    std::unordered_map<int64_t, std::pair<int64_t, std::string>> enc_map;
    for (const auto& [id, item] : raw) enc_map[id] = {item.parent_id, item.enc_name};
    std::map<int64_t, DirRow> rows;
    for (const auto& [id, item] : raw) {
        DirRow row;
        row.id = item.id;
        row.parent_id = item.parent_id;
        row.enc_name = item.enc_name;
        row.name_blob = item.name_blob;
        row.mode = item.mode;
        row.mtime_ns = item.mtime_ns;
        row.name = row.parent_id == 0 ? std::string() : decryptString(row.name_blob, crypto::dirNameAssociatedData(row.parent_id));
        auto parent_it = rows.find(row.parent_id);
        if (row.parent_id != 0 && parent_it == rows.end()) {
            util::throwError("orphaned directory row in vault");
        }
        row.rel_path = row.parent_id == 0 ? std::string() : (parent_it->second.rel_path.empty() ? row.name : parent_it->second.rel_path + "/" + row.name);
        row.enc_rel_path = row.parent_id == 0
                               ? std::string()
                               : (parent_it->second.enc_rel_path.empty()
                                      ? row.enc_name
                                      : parent_it->second.enc_rel_path + "/" + row.enc_name);
        rows[id] = std::move(row);
    }
    std::vector<DirRow> out;
    out.reserve(rows.size());
    for (auto& [id, row] : rows) {
        (void)id;
        out.push_back(std::move(row));
    }
    return out;
}

int64_t Vault::Impl::insertArchive(
    int64_t dir_id,
    const std::string& enc_name,
    const std::string& password,
    uint64_t size,
    const std::array<uint8_t, 32>& sha256,
    uint64_t source_bytes,
    uint32_t entry_count,
    int part_seq,
    int64_t created_ns) {
    checkUnlocked();
    const auto password_blob = encryptString(password, crypto::passwordAssociatedData(enc_name));
    Stmt stmt(
        db,
        "INSERT INTO archives(dir_id,enc_name,password_blob,size,sha256,source_bytes,entry_count,part_seq,verified,created_ns) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,?9)");
    stmt.bind(1, dir_id);
    stmt.bind(2, enc_name);
    stmt.bind(3, password_blob);
    stmt.bind(4, static_cast<int64_t>(size));
    stmt.bind(5, std::vector<uint8_t>(sha256.begin(), sha256.end()));
    stmt.bind(6, static_cast<int64_t>(source_bytes));
    stmt.bind(7, static_cast<int64_t>(entry_count));
    stmt.bind(8, part_seq);
    stmt.bind(9, created_ns);
    stmt.run();
    return sqlite3_last_insert_rowid(db);
}

int64_t Vault::Impl::insertEntry(
    int64_t archive_id,
    int64_t dir_id,
    const std::string& orig_name,
    const std::string& rel_path,
    uint64_t size,
    int64_t mtime_ns,
    uint32_t mode,
    const std::array<uint8_t, 32>& sha256,
    bool superseded) {
    checkUnlocked();
    if (!util::isSafeComponent(orig_name)) util::throwError("unsafe source file name");
    const auto name_blob = encryptString(orig_name, crypto::fileNameAssociatedData(dir_id));
    const auto path_index = indexOf(rel_path);
    const auto fold_index = foldIndexOf(rel_path);
    Stmt stmt(
        db,
        "INSERT INTO entries(dir_id,archive_id,name_blob,path_index,path_index_fold,size,mtime_ns,mode,sha256,superseded) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)");
    stmt.bind(1, dir_id);
    stmt.bind(2, archive_id);
    stmt.bind(3, name_blob);
    stmt.bind(4, std::vector<uint8_t>(path_index.begin(), path_index.end()));
    stmt.bind(5, std::vector<uint8_t>(fold_index.begin(), fold_index.end()));
    stmt.bind(6, static_cast<int64_t>(size));
    stmt.bind(7, mtime_ns);
    stmt.bind(8, static_cast<int64_t>(mode));
    stmt.bind(9, std::vector<uint8_t>(sha256.begin(), sha256.end()));
    stmt.bind(10, superseded ? 1 : 0);
    stmt.run();
    return sqlite3_last_insert_rowid(db);
}

void Vault::Impl::setArchiveSidecar(
    int64_t archive_id,
    const std::string& sidecar_name,
    uint64_t size,
    const std::array<uint8_t, 32>& sha256) {
    Stmt stmt(
        db,
        "UPDATE archives SET sidecar_name=?1, sidecar_size=?2, sidecar_sha256=?3, sidecar_verified=1 WHERE id=?4");
    stmt.bind(1, sidecar_name);
    stmt.bind(2, static_cast<int64_t>(size));
    stmt.bind(3, std::vector<uint8_t>(sha256.begin(), sha256.end()));
    stmt.bind(4, archive_id);
    stmt.run();
}

void Vault::Impl::setArchiveVerified(int64_t archive_id, bool primary, bool sidecar) {
    Stmt stmt(
        db,
        "UPDATE archives SET verified=MAX(verified,?1), sidecar_verified=MAX(sidecar_verified,?2) WHERE id=?3");
    stmt.bind(1, primary ? 1 : 0);
    stmt.bind(2, sidecar ? 1 : 0);
    stmt.bind(3, archive_id);
    stmt.run();
}

void Vault::Impl::supersedePath(const std::string& rel_path) {
    const auto idx = indexOf(rel_path);
    Stmt stmt(db, "UPDATE entries SET superseded=1 WHERE path_index=?1 AND superseded=0");
    stmt.bind(1, std::vector<uint8_t>(idx.begin(), idx.end()));
    stmt.run();
}

void Vault::Impl::setEntryCurrent(int64_t entry_id) {
    Stmt stmt(db, "UPDATE entries SET superseded=0 WHERE id=?1");
    stmt.bind(1, entry_id);
    stmt.run();
}

std::optional<ArchiveRow> Vault::Impl::archiveById(int64_t archive_id) const {
    Stmt stmt(
        db,
        "SELECT id,dir_id,enc_name,sidecar_name,password_blob,size,sidecar_size,source_bytes,entry_count,part_seq,"
        "verified,sidecar_verified,sha256,sidecar_sha256,created_ns FROM archives WHERE id=?1");
    stmt.bind(1, archive_id);
    if (!stmt.step()) return std::nullopt;
    ArchiveRow row;
    row.id = stmt.columnInt64(0);
    row.dir_id = stmt.columnInt64(1);
    row.enc_name = stmt.columnText(2);
    row.sidecar_name = stmt.columnText(3);
    row.password_blob = stmt.columnBlob(4);
    row.size = static_cast<uint64_t>(stmt.columnInt64(5));
    row.sidecar_size = static_cast<uint64_t>(stmt.columnInt64(6));
    row.source_bytes = static_cast<uint64_t>(stmt.columnInt64(7));
    row.entry_count = static_cast<uint32_t>(stmt.columnInt64(8));
    row.part = static_cast<int>(stmt.columnInt64(9));
    row.verified = stmt.columnInt(10) != 0;
    row.sidecar_verified = stmt.columnInt(11) != 0;
    const auto sha = stmt.columnBlob(12);
    if (sha.size() == 32) std::copy(sha.begin(), sha.end(), row.sha256.begin());
    const auto side_sha = stmt.columnBlob(13);
    if (side_sha.size() == 32) std::copy(side_sha.begin(), side_sha.end(), row.sidecar_sha256.begin());
    row.created_ns = stmt.columnInt64(14);
    return row;
}

std::vector<ArchiveRow> Vault::Impl::allArchives() const {
    Stmt stmt(db, "SELECT id FROM archives ORDER BY id ASC");
    std::vector<int64_t> ids;
    while (stmt.step()) ids.push_back(stmt.columnInt64(0));
    std::vector<ArchiveRow> out;
    for (int64_t id : ids) {
        auto row = archiveById(id);
        if (row) out.push_back(std::move(*row));
    }
    return out;
}

std::vector<ArchiveRow> Vault::Impl::archivesForPart(int part_seq) const {
    Stmt stmt(db, "SELECT id FROM archives WHERE part_seq=?1 ORDER BY id ASC");
    stmt.bind(1, part_seq);
    std::vector<int64_t> ids;
    while (stmt.step()) ids.push_back(stmt.columnInt64(0));
    std::vector<ArchiveRow> out;
    for (int64_t id : ids) {
        auto row = archiveById(id);
        if (row) out.push_back(std::move(*row));
    }
    return out;
}

std::string Vault::Impl::passwordForArchive(int64_t archive_id) const {
    auto row = archiveById(archive_id);
    if (!row) util::throwError("archive record not found");
    return decryptString(row->password_blob, crypto::passwordAssociatedData(row->enc_name));
}

void Vault::Impl::ensurePart(int seq, int64_t created_ns) {
    Stmt stmt(db, "INSERT OR IGNORE INTO parts(seq,status,created_ns) VALUES(?1,'building',?2)");
    stmt.bind(1, seq);
    stmt.bind(2, created_ns);
    stmt.run();
}

void Vault::Impl::addPartStats(
    int seq,
    uint64_t archive_bytes,
    uint64_t source_bytes,
    uint32_t archive_count) {
    Stmt stmt(
        db,
        "UPDATE parts SET archive_bytes=archive_bytes+?1, source_bytes=source_bytes+?2, "
        "archive_count=archive_count+?3 WHERE seq=?4");
    stmt.bind(1, static_cast<int64_t>(archive_bytes));
    stmt.bind(2, static_cast<int64_t>(source_bytes));
    stmt.bind(3, static_cast<int64_t>(archive_count));
    stmt.bind(4, seq);
    stmt.run();
}

void Vault::Impl::setPartReady(int seq, const std::string& manifest, int64_t completed_ns) {
    Stmt stmt(db, "UPDATE parts SET status='ready', manifest=?1, completed_ns=?2 WHERE seq=?3");
    stmt.bind(1, manifest);
    stmt.bind(2, completed_ns);
    stmt.bind(3, seq);
    stmt.run();
}

std::vector<PartRow> Vault::Impl::allParts() const {
    Stmt stmt(
        db,
        "SELECT seq,status,archive_bytes,source_bytes,archive_count,manifest,created_ns,completed_ns "
        "FROM parts ORDER BY seq ASC");
    std::vector<PartRow> out;
    while (stmt.step()) {
        PartRow row;
        row.seq = static_cast<int>(stmt.columnInt64(0));
        row.status = stmt.columnText(1);
        row.archive_bytes = static_cast<uint64_t>(stmt.columnInt64(2));
        row.source_bytes = static_cast<uint64_t>(stmt.columnInt64(3));
        row.archive_count = static_cast<uint32_t>(stmt.columnInt64(4));
        row.manifest = stmt.columnText(5);
        row.created_ns = stmt.columnInt64(6);
        row.completed_ns = stmt.columnInt64(7);
        out.push_back(std::move(row));
    }
    return out;
}

void Vault::Impl::initSchema() {
    exec(
        "CREATE TABLE IF NOT EXISTS meta ("
        " key TEXT PRIMARY KEY NOT NULL,"
        " value BLOB NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS dirs ("
        " id INTEGER PRIMARY KEY,"
        " parent_id INTEGER REFERENCES dirs(id) ON DELETE CASCADE,"
        " enc_name TEXT NOT NULL,"
        " name_blob BLOB,"
        " path_index BLOB NOT NULL,"
        " path_index_fold BLOB NOT NULL,"
        " mode INTEGER NOT NULL DEFAULT 0,"
        " mtime_ns INTEGER NOT NULL DEFAULT 0,"
        " UNIQUE(parent_id, enc_name)"
        ");"
        "CREATE UNIQUE INDEX IF NOT EXISTS dirs_path_idx ON dirs(path_index);"
        "CREATE INDEX IF NOT EXISTS dirs_parent_idx ON dirs(parent_id);"
        "CREATE TABLE IF NOT EXISTS archives ("
        " id INTEGER PRIMARY KEY,"
        " dir_id INTEGER NOT NULL REFERENCES dirs(id) ON DELETE CASCADE,"
        " enc_name TEXT NOT NULL,"
        " password_blob BLOB NOT NULL,"
        " size INTEGER NOT NULL,"
        " sha256 BLOB NOT NULL,"
        " source_bytes INTEGER NOT NULL,"
        " entry_count INTEGER NOT NULL,"
        " part_seq INTEGER NOT NULL,"
        " verified INTEGER NOT NULL DEFAULT 0,"
        " created_ns INTEGER NOT NULL,"
        " sidecar_name TEXT,"
        " sidecar_size INTEGER,"
        " sidecar_sha256 BLOB,"
        " sidecar_verified INTEGER NOT NULL DEFAULT 0,"
        " UNIQUE(dir_id, enc_name)"
        ");"
        "CREATE INDEX IF NOT EXISTS archives_part_idx ON archives(part_seq);"
        "CREATE TABLE IF NOT EXISTS entries ("
        " id INTEGER PRIMARY KEY,"
        " dir_id INTEGER NOT NULL REFERENCES dirs(id) ON DELETE CASCADE,"
        " archive_id INTEGER NOT NULL REFERENCES archives(id) ON DELETE CASCADE,"
        " name_blob BLOB NOT NULL,"
        " path_index BLOB NOT NULL,"
        " path_index_fold BLOB NOT NULL,"
        " size INTEGER NOT NULL,"
        " mtime_ns INTEGER NOT NULL,"
        " mode INTEGER NOT NULL,"
        " sha256 BLOB NOT NULL,"
        " superseded INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE UNIQUE INDEX IF NOT EXISTS entries_path_idx ON entries(path_index) WHERE superseded=0;"
        "CREATE INDEX IF NOT EXISTS entries_archive_idx ON entries(archive_id);"
        "CREATE INDEX IF NOT EXISTS entries_dir_idx ON entries(dir_id);"
        "CREATE TABLE IF NOT EXISTS parts ("
        " seq INTEGER PRIMARY KEY,"
        " status TEXT NOT NULL,"
        " archive_bytes INTEGER NOT NULL DEFAULT 0,"
        " source_bytes INTEGER NOT NULL DEFAULT 0,"
        " archive_count INTEGER NOT NULL DEFAULT 0,"
        " manifest TEXT,"
        " created_ns INTEGER NOT NULL,"
        " completed_ns INTEGER NOT NULL DEFAULT 0"
        ");");
}

void Vault::Impl::insertRootDir() {
    const auto path_index = indexOf("");
    const auto fold_index = foldIndexOf("");
    Stmt stmt(
        db,
        "INSERT INTO dirs(parent_id,enc_name,name_blob,path_index,path_index_fold,mode,mtime_ns) "
        "VALUES(NULL,'',NULL,?1,?2,?3,?4)");
    stmt.bind(1, std::vector<uint8_t>(path_index.begin(), path_index.end()));
    stmt.bind(2, std::vector<uint8_t>(fold_index.begin(), fold_index.end()));
    stmt.bind(3, 0755);
    stmt.bind(4, util::nowNs());
    stmt.run();
}

// ---------------------------------------------------------------------------
// MasterKey and key files
// ---------------------------------------------------------------------------

struct MasterKey::Impl {
    std::array<uint8_t, crypto::kKeyBytes> bytes{};
    ~Impl() { sodium_memzero(bytes.data(), bytes.size()); }
};

MasterKey::MasterKey(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
MasterKey::MasterKey(MasterKey&&) noexcept = default;
MasterKey& MasterKey::operator=(MasterKey&&) noexcept = default;
MasterKey::~MasterKey() = default;

MasterKey MasterKey::generate() {
    crypto::ensureSodium();
    auto impl = std::make_unique<Impl>();
    impl->bytes = crypto::randomKey();
    return MasterKey(std::move(impl));
}

std::optional<MasterKey> MasterKey::fromRaw(const std::vector<uint8_t>& raw, std::string* error) {
    if (raw.size() != crypto::kKeyBytes) {
        if (error) *error = "master key must be exactly 32 bytes";
        return std::nullopt;
    }
    auto impl = std::make_unique<Impl>();
    std::copy(raw.begin(), raw.end(), impl->bytes.begin());
    return MasterKey(std::move(impl));
}

bool saveKeyFile(const fs::path& path, const MasterKey& key, std::string* error) {
    try {
        if (!key.impl_) util::throwError("invalid master key");
        util::atomicWriteFile(
            path, key.impl_->bytes.data(), key.impl_->bytes.size(), 0600);
        return true;
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return false;
    }
}

std::optional<MasterKey> loadKeyFile(const fs::path& path, std::string* error) {
    try {
        std::error_code ec;
        if (!fs::is_regular_file(path, ec)) util::throwError("key file not found: " + util::pathToUtf8(path));
#ifndef _WIN32
        struct stat st {};
        if (::stat(path.c_str(), &st) != 0) util::throwError("cannot stat key file");
        if ((st.st_mode & 0077) != 0) {
            util::throwError("key file permissions are too open (require chmod 600): " + util::pathToUtf8(path));
        }
#endif
        std::ifstream in(path, std::ios::binary);
        if (!in) util::throwError("cannot read key file: " + util::pathToUtf8(path));
        std::vector<uint8_t> bytes(crypto::kKeyBytes);
        in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (in.gcount() != static_cast<std::streamsize>(bytes.size())) {
            util::throwError("key file must contain exactly 32 bytes");
        }
        char extra = 0;
        if (in.get(extra)) util::throwError("key file must contain exactly 32 bytes");
        auto key = MasterKey::fromRaw(bytes, error);
        sodium_memzero(bytes.data(), bytes.size());
        return key;
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return std::nullopt;
    }
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

Vault::Vault(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Vault::Vault(Vault&&) noexcept = default;
Vault& Vault::operator=(Vault&&) noexcept = default;
Vault::~Vault() = default;

std::unique_ptr<Vault> Vault::createWithPassphrase(
    const fs::path& db_path,
    const std::string& passphrase,
    const KdfParams& params,
    std::string* error) {
    try {
        if (passphrase.empty()) util::throwError("passphrase must not be empty");
        crypto::ensureSodium();
        KdfParams effective = params;
        bool zero_salt = true;
        for (uint8_t b : effective.salt) zero_salt = zero_salt && b == 0;
        if (zero_salt) {
            const auto salt = util::randomBytes(effective.salt.size());
            std::copy(salt.begin(), salt.end(), effective.salt.begin());
        }
        if (effective.ops < crypto_pwhash_OPSLIMIT_MIN ||
            effective.mem_bytes < crypto_pwhash_MEMLIMIT_MIN) {
            util::throwError("KDF parameters are below the libsodium minimum");
        }
        const auto key = crypto::deriveKey(passphrase, effective);
        return createVaultImpl(db_path, key, KeyMode::Passphrase, effective, error);
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return nullptr;
    }
}

std::unique_ptr<Vault> Vault::createWithKey(
    const fs::path& db_path,
    const MasterKey& key,
    std::string* error) {
    try {
        if (!key.impl_) util::throwError("invalid master key");
        KdfParams none;
        none.ops = 0;
        none.mem_bytes = 0;
        return createVaultImpl(db_path, key.impl_->bytes, KeyMode::RawKey, none, error);
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return nullptr;
    }
}

std::unique_ptr<Vault> Vault::open(const fs::path& db_path, std::string* error) {
    try {
        auto resolved = resolveDbPath(db_path);
        if (!resolved) util::throwError("no treecrypt database found at " + util::pathToUtf8(db_path));
        sqlite3* db = nullptr;
        const int rc = sqlite3_open_v2(
            util::pathToUtf8(*resolved).c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX,
            nullptr);
        if (rc != SQLITE_OK) {
            std::string msg = db ? sqlite3_errmsg(db) : "cannot open database";
            if (db) sqlite3_close(db);
            util::throwError("cannot open vault database: " + msg);
        }
        auto impl = std::make_unique<Impl>();
        impl->db_path = *resolved;
        impl->db = db;
        db = nullptr;
        applyDatabasePragmas(impl->db);
        if (impl->getMetaText("format") != "treecrypt") util::throwError("not a treecrypt vault");
        const int version = std::stoi(impl->getMetaText("format_version"));
        if (version != kFormatVersion) {
            util::throwError("unsupported vault format version " + std::to_string(version));
        }
        const std::string kdf = impl->getMetaText("kdf");
        impl->key_mode = kdf == "rawkey" ? KeyMode::RawKey : KeyMode::Passphrase;
        impl->kdf.ops = static_cast<uint64_t>(std::stoull(impl->getMetaText("kdf_ops")));
        impl->kdf.mem_bytes = static_cast<uint64_t>(std::stoull(impl->getMetaText("kdf_mem")));
        const std::string salt_hex = impl->getMetaText("kdf_salt");
        if (!salt_hex.empty()) {
            bool ok = false;
            auto salt = util::fromHex(salt_hex, &ok);
            if (!ok || salt.size() != impl->kdf.salt.size()) util::throwError("invalid KDF salt in vault");
            std::copy(salt.begin(), salt.end(), impl->kdf.salt.begin());
        }
        impl->getMetaBlob("master_check"); // validate presence
        secureDatabasePermissions(*resolved);
        return VaultInternals::make(std::move(impl));
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return nullptr;
    }
}

bool Vault::unlock(const std::string& passphrase, std::string* error) {
    try {
        if (!impl_) util::throwError("invalid vault");
        if (impl_->key_mode == KeyMode::RawKey) util::throwError("this vault requires a key file, not a passphrase");
        if (passphrase.empty()) util::throwError("passphrase must not be empty");
        const auto candidate = crypto::deriveKey(passphrase, impl_->kdf);
        const auto check = impl_->getMetaBlob("master_check");
        if (!verifyMasterCheck(candidate, check)) util::throwError("incorrect passphrase");
        impl_->prepareKey(candidate);
        return true;
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return false;
    }
}

bool Vault::unlockWithKey(const MasterKey& key, std::string* error) {
    try {
        if (!impl_) util::throwError("invalid vault");
        if (!key.impl_) util::throwError("invalid master key");
        const auto check = impl_->getMetaBlob("master_check");
        if (!verifyMasterCheck(key.impl_->bytes, check)) util::throwError("incorrect master key");
        impl_->prepareKey(key.impl_->bytes);
        return true;
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return false;
    }
}

bool Vault::isUnlocked() const { return impl_ && impl_->unlocked; }
KeyMode Vault::keyMode() const { return impl_->key_mode; }
KdfParams Vault::kdfParams() const { return impl_->kdf; }
fs::path Vault::dbPath() const { return impl_->db_path; }

fs::path Vault::encryptedRoot() const {
    fs::path parent = impl_->db_path.parent_path();
    if (parent.filename() == ".treecrypt") return parent.parent_path();
    return parent;
}

std::vector<DirInfo> Vault::listDirs() const {
    std::vector<DirInfo> out;
    for (auto& row : impl_->allDirs()) {
        DirInfo info;
        info.id = row.id;
        info.parent_id = row.parent_id;
        info.name = row.name;
        info.rel_path = row.rel_path;
        info.encrypted_rel_path = row.enc_rel_path;
        info.mtime_ns = row.mtime_ns;
        info.mode = row.mode;
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<FileInfo> Vault::listFiles() const {
    impl_->checkUnlocked();
    const auto dirs = listDirs();
    std::unordered_map<int64_t, const DirInfo*> dir_map;
    for (const auto& dir : dirs) dir_map[dir.id] = &dir;
    Stmt stmt(
        impl_->db,
        "SELECT e.id,e.dir_id,e.archive_id,e.name_blob,e.size,e.mtime_ns,e.mode,e.sha256,"
        "a.enc_name,a.sidecar_name,a.part_seq,a.verified "
        "FROM entries e JOIN archives a ON a.id=e.archive_id "
        "WHERE e.superseded=0 ORDER BY e.id ASC");
    std::vector<FileInfo> out;
    while (stmt.step()) {
        const int64_t id = stmt.columnInt64(0);
        const int64_t dir_id = stmt.columnInt64(1);
        const int64_t archive_id = stmt.columnInt64(2);
        const std::string name = impl_->decryptString(
            stmt.columnBlob(3), crypto::fileNameAssociatedData(dir_id));
        if (!util::isSafeComponent(name)) util::throwError("unsafe file name in vault");
        auto dir_it = dir_map.find(dir_id);
        if (dir_it == dir_map.end()) util::throwError("file refers to missing directory");
        const DirInfo& dir = *dir_it->second;
        FileInfo info;
        info.id = id;
        info.dir_id = dir_id;
        info.archive_id = archive_id;
        info.name = name;
        info.rel_path = dir.rel_path.empty() ? name : dir.rel_path + "/" + name;
        info.size = static_cast<uint64_t>(stmt.columnInt64(4));
        info.mtime_ns = stmt.columnInt64(5);
        info.mode = static_cast<uint32_t>(stmt.columnInt64(6));
        const auto sha = stmt.columnBlob(7);
        if (sha.size() == 32) std::copy(sha.begin(), sha.end(), info.sha256.begin());
        const std::string archive_name = stmt.columnText(8);
        const std::string sidecar_name = stmt.columnText(9);
        info.archive_rel_path =
            dir.encrypted_rel_path.empty() ? archive_name : dir.encrypted_rel_path + "/" + archive_name;
        if (!sidecar_name.empty()) {
            info.sidecar_rel_path = dir.encrypted_rel_path.empty()
                                        ? sidecar_name
                                        : dir.encrypted_rel_path + "/" + sidecar_name;
            info.has_sidecar = true;
        }
        info.part = static_cast<int>(stmt.columnInt64(10));
        info.archive_verified = stmt.columnInt(11) != 0;
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<ArchiveInfo> Vault::listArchives() const {
    impl_->checkUnlocked();
    const auto dirs = listDirs();
    std::unordered_map<int64_t, const DirInfo*> dir_map;
    for (const auto& dir : dirs) dir_map[dir.id] = &dir;
    std::vector<ArchiveInfo> out;
    for (auto& row : impl_->allArchives()) {
        auto dir_it = dir_map.find(row.dir_id);
        if (dir_it == dir_map.end()) util::throwError("archive refers to missing directory");
        ArchiveInfo info;
        info.id = row.id;
        info.dir_id = row.dir_id;
        info.part = row.part;
        info.encrypted_rel_path = dir_it->second->encrypted_rel_path.empty()
                                      ? row.enc_name
                                      : dir_it->second->encrypted_rel_path + "/" + row.enc_name;
        if (!row.sidecar_name.empty()) {
            info.sidecar_rel_path = dir_it->second->encrypted_rel_path.empty()
                                        ? row.sidecar_name
                                        : dir_it->second->encrypted_rel_path + "/" + row.sidecar_name;
            info.has_sidecar = true;
        }
        info.archive_size = row.size;
        info.sidecar_size = row.sidecar_size;
        info.source_bytes = row.source_bytes;
        info.entry_count = row.entry_count;
        info.sha256 = row.sha256;
        info.sidecar_sha256 = row.sidecar_sha256;
        info.verified = row.verified;
        info.sidecar_verified = row.sidecar_verified;
        info.created_ns = row.created_ns;
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<PartInfo> Vault::listParts() const {
    impl_->checkUnlocked();
    std::vector<PartInfo> out;
    for (auto& row : impl_->allParts()) {
        PartInfo info;
        info.seq = row.seq;
        info.status = row.status;
        info.archive_bytes = row.archive_bytes;
        info.source_bytes = row.source_bytes;
        info.archive_count = row.archive_count;
        info.manifest = row.manifest.empty() ? fs::path() : encryptedRoot() / util::pathFromUtf8(row.manifest);
        info.created_ns = row.created_ns;
        info.completed_ns = row.completed_ns;
        out.push_back(std::move(info));
    }
    return out;
}

std::optional<FileInfo> Vault::findFile(const std::string& rel_path) const {
    const std::string normalized = util::normalizeRelInput(rel_path);
    const auto index = impl_->indexOf(normalized);
    impl_->checkUnlocked();
    const auto dirs = listDirs();
    std::unordered_map<int64_t, const DirInfo*> dir_map;
    for (const auto& dir : dirs) dir_map[dir.id] = &dir;
    Stmt stmt(
        impl_->db,
        "SELECT e.id,e.dir_id,e.archive_id,e.name_blob,e.size,e.mtime_ns,e.mode,e.sha256,"
        "a.enc_name,a.sidecar_name,a.part_seq,a.verified "
        "FROM entries e JOIN archives a ON a.id=e.archive_id "
        "WHERE e.path_index=?1 AND e.superseded=0");
    stmt.bind(1, std::vector<uint8_t>(index.begin(), index.end()));
    if (!stmt.step()) return std::nullopt;
    const int64_t dir_id = stmt.columnInt64(1);
    auto dir_it = dir_map.find(dir_id);
    if (dir_it == dir_map.end()) return std::nullopt;
    const std::string name = impl_->decryptString(
        stmt.columnBlob(3), crypto::fileNameAssociatedData(dir_id));
    FileInfo info;
    info.id = stmt.columnInt64(0);
    info.dir_id = dir_id;
    info.archive_id = stmt.columnInt64(2);
    info.name = name;
    info.rel_path = dir_it->second->rel_path.empty() ? name : dir_it->second->rel_path + "/" + name;
    info.size = static_cast<uint64_t>(stmt.columnInt64(4));
    info.mtime_ns = stmt.columnInt64(5);
    info.mode = static_cast<uint32_t>(stmt.columnInt64(6));
    const auto sha = stmt.columnBlob(7);
    if (sha.size() == 32) std::copy(sha.begin(), sha.end(), info.sha256.begin());
    const std::string archive_name = stmt.columnText(8);
    const std::string sidecar_name = stmt.columnText(9);
    info.archive_rel_path = dir_it->second->encrypted_rel_path.empty()
                                ? archive_name
                                : dir_it->second->encrypted_rel_path + "/" + archive_name;
    if (!sidecar_name.empty()) {
        info.sidecar_rel_path = dir_it->second->encrypted_rel_path.empty()
                                    ? sidecar_name
                                    : dir_it->second->encrypted_rel_path + "/" + sidecar_name;
        info.has_sidecar = true;
    }
    info.part = static_cast<int>(stmt.columnInt64(10));
    info.archive_verified = stmt.columnInt(11) != 0;
    return info;
}

std::optional<DirInfo> Vault::findDir(const std::string& rel_path) const {
    const std::string normalized = util::normalizeRelInput(rel_path);
    for (auto& dir : listDirs()) {
        if (dir.rel_path == normalized) return dir;
    }
    return std::nullopt;
}

std::vector<FileInfo> Vault::searchFiles(const std::string& needle, size_t limit) const {
    const std::string lower_needle = util::lowerAscii(needle);
    std::vector<FileInfo> out;
    for (auto& file : listFiles()) {
        if (lower_needle.empty() || util::lowerAscii(file.rel_path).find(lower_needle) != std::string::npos) {
            out.push_back(std::move(file));
            if (limit && out.size() >= limit) break;
        }
    }
    return out;
}

DirNode Vault::tree() const {
    const auto dirs = listDirs();
    const auto files = listFiles();
    std::map<int64_t, DirNode> nodes;
    for (const auto& dir : dirs) nodes[dir.id].info = dir;
    for (const auto& file : files) {
        auto it = nodes.find(file.dir_id);
        if (it != nodes.end()) it->second.files.push_back(file);
    }
    int64_t root_id = 0;
    for (auto it = dirs.rbegin(); it != dirs.rend(); ++it) {
        if (it->parent_id == 0) {
            root_id = it->id;
            continue;
        }
        auto child = nodes.find(it->id);
        auto parent = nodes.find(it->parent_id);
        if (child != nodes.end() && parent != nodes.end()) {
            parent->second.children.push_back(std::move(child->second));
            nodes.erase(child);
        }
    }
    if (root_id == 0 || nodes.find(root_id) == nodes.end()) return DirNode{};
    auto root = std::move(nodes[root_id]);
    std::function<void(DirNode&)> sort_node = [&](DirNode& node) {
        std::sort(
            node.children.begin(), node.children.end(),
            [](const DirNode& a, const DirNode& b) { return a.info.name < b.info.name; });
        std::sort(
            node.files.begin(), node.files.end(),
            [](const FileInfo& a, const FileInfo& b) { return a.name < b.name; });
        for (auto& child : node.children) sort_node(child);
    };
    sort_node(root);
    return root;
}

uint64_t Vault::fileCount() const {
    impl_->checkUnlocked();
    Stmt stmt(impl_->db, "SELECT COUNT(*) FROM entries WHERE superseded=0");
    stmt.step();
    return static_cast<uint64_t>(stmt.columnInt64(0));
}

uint64_t Vault::archiveCount() const {
    impl_->checkUnlocked();
    Stmt stmt(impl_->db, "SELECT COUNT(*) FROM archives");
    stmt.step();
    return static_cast<uint64_t>(stmt.columnInt64(0));
}

uint64_t Vault::encryptedBytes() const {
    impl_->checkUnlocked();
    Stmt stmt(impl_->db, "SELECT COALESCE(SUM(size + COALESCE(sidecar_size,0)),0) FROM archives");
    stmt.step();
    return static_cast<uint64_t>(stmt.columnInt64(0));
}

fs::path conventionalDatabasePath(const fs::path& encrypted_root) {
    return encrypted_root / ".treecrypt" / "treecrypt.db";
}

std::optional<fs::path> databasePathForRoot(const fs::path& root_or_db) {
    return resolveDbPath(root_or_db);
}

#ifndef TREECRYPT_VERSION
#  define TREECRYPT_VERSION "0.0.0-unknown"
#endif

const char* versionString() { return TREECRYPT_VERSION; }

const char* keyModeName(KeyMode mode) {
    return mode == KeyMode::Passphrase ? "passphrase" : "raw-key";
}

std::string pathToUtf8(const fs::path& path) { return util::pathToUtf8(path); }
fs::path pathFromUtf8(const std::string& text) { return util::pathFromUtf8(text); }
std::string formatBytes(uint64_t bytes) { return util::formatBytes(bytes); }

} // namespace treecrypt
