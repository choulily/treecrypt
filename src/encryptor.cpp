#include <sodium.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <numeric>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

#include "crypto.h"
#include "sevenzip.h"
#include "treecrypt/treecrypt.h"
#include "util.h"
#include "vault_internal.h"

namespace treecrypt {

namespace fs = std::filesystem;

namespace {

constexpr size_t kMaxFilesPerArchive = 512;
constexpr size_t kMaxCommandLineBytes = 16 * 1024;

std::string joinRel(const std::string& parent, const std::string& child) {
    if (parent.empty()) return child;
    return parent + "/" + child;
}

int64_t queryCount(sqlite3* db, const char* sql) {
    Stmt stmt(db, sql);
    if (!stmt.step()) return 0;
    return stmt.columnInt64(0);
}

std::string makeTempName(const std::string& suffix, const std::string& extension) {
    return "." + util::randomAlnum(12) + suffix + extension;
}

class TempFileGuard {
public:
    explicit TempFileGuard(fs::path path) : path_(std::move(path)) {}
    ~TempFileGuard() {
        if (!released_ && !path_.empty()) {
            std::error_code ec;
            fs::remove(path_, ec);
        }
    }
    void release() { released_ = true; }
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
    bool released_ = false;
};

} // namespace

class Encryptor {
public:
    Encryptor(
        Vault& vault,
        fs::path source,
        fs::path encrypted_root,
        EncryptOptions options,
        ProgressFn progress,
        PartFn on_part)
        : vault_(vault),
          impl_(*vault.impl_),
          source_(std::move(source)),
          encrypted_root_(std::move(encrypted_root)),
          options_(std::move(options)),
          progress_(std::move(progress)),
          on_part_(std::move(on_part)) {}

    EncryptResult run() {
        result_.db_path = impl_.db_path;
        try {
            runInternal();
            result_.ok = true;
        } catch (const std::exception& ex) {
            result_.ok = false;
            result_.error = ex.what();
        }
        if (!result_.ok && result_.error.empty()) result_.error = "encryption failed";
        return result_;
    }

private:
    struct FileItem {
        fs::path abs;
        std::string name;
        std::string rel;
        uint64_t size = 0;
        int64_t mtime_ns = 0;
        uint32_t mode = 0;
        std::array<uint8_t, 32> sha256{};
    };

    struct ScanDir {
        fs::path abs;
        std::string rel;
        std::string enc_name;
        std::string enc_rel;
        int64_t db_id = 0;
        size_t parent = static_cast<size_t>(-1);
        std::vector<size_t> children;
        std::vector<FileItem> files;
        uint32_t mode = 0755;
        int64_t mtime_ns = 0;
        bool existing = false;
    };

    struct Group {
        size_t dir_index = 0;
        std::vector<FileItem> files;
        uint64_t source_bytes = 0;
    };

    struct PendingArchive {
        fs::path final_path;
        fs::path sidecar_path;
        fs::path sidecar_temp;
        std::string enc_name;
        std::string sidecar_name;
        std::string password;
        uint64_t size = 0;
        uint64_t sidecar_size = 0;
        std::array<uint8_t, 32> sha256{};
        std::array<uint8_t, 32> sidecar_sha256{};
        bool verified = false;
        bool sidecar_verified = false;
    };

    Vault& vault_;
    Vault::Impl& impl_;
    fs::path source_;
    fs::path encrypted_root_;
    EncryptOptions options_;
    ProgressFn progress_;
    PartFn on_part_;
    EncryptResult result_;
    SevenZip* zip_ = nullptr;
    std::unique_ptr<SevenZip> zip_holder_;

    std::vector<ScanDir> dirs_;
    std::vector<Group> groups_;
    uint64_t total_files_ = 0;
    uint64_t total_bytes_ = 0;
    uint64_t files_done_ = 0;
    uint64_t bytes_done_ = 0;
    int current_part_ = 0;
    int next_part_ = 1;
    uint64_t part_bytes_ = 0;
    bool unsupported_in_source_ = false;

    void runInternal();
    void validate();
    void scan();
    void scanDirectory(size_t dir_index);
    size_t createOrReuseDirectory(
        size_t parent_index,
        const fs::path& abs,
        const std::string& rel,
        uint32_t mode,
        int64_t mtime_ns);
    void buildGroups();
    size_t dir_index_push(ScanDir&& dir);
    void processGroup(const Group& group);
    void finalizePart();
    void renameInPlace();
    void report(Phase phase, const std::string& current = {});
    fs::path archiveTargetDirectory(const ScanDir& dir) const;
    bool directoryNameTaken(int64_t parent_id, const std::string& name) const;
    bool archiveNameTaken(int64_t dir_id, const std::string& name) const;
    bool existingEntryStats(const std::string& rel, uint64_t* size, int64_t* mtime_ns) const;
    std::string uniqueDirName(int64_t parent_id) const;
    std::string uniqueArchiveName(int64_t dir_id) const;
    void removeGroupOutputs(const PendingArchive& pending);
    void commitArchive(
        const ScanDir& dir,
        const std::vector<FileItem>& files,
        uint64_t source_bytes,
        PendingArchive& pending,
        int part_seq);
};

void Encryptor::validate() {
    options_.solo_threshold = std::max<uint64_t>(1, options_.solo_threshold);
    options_.group_limit = std::max<uint64_t>(1, options_.group_limit);
    options_.compression_level = std::clamp(options_.compression_level, 0, 9);
    if (options_.mode == EncryptMode::InPlace && options_.incremental) {
        util::throwError("incremental mode is not supported for in-place encryption");
    }
    if (options_.mode == EncryptMode::InPlace && options_.sidecar_max_bytes > 0) {
        // Supported, but keep the warning explicit: it doubles small data in place.
        result_.warnings.push_back(
            "in-place encryption with sidecars stores a second encrypted copy of small archives");
    }
    crypto::ensureSodium();
    fs::path source_abs = util::weaklyCanonical(source_);
    fs::path root_abs = util::weaklyCanonical(encrypted_root_);
    source_ = source_abs;
    encrypted_root_ = root_abs;

    std::error_code ec;
    if (!fs::is_directory(source_, ec)) util::throwError("source is not a directory: " + util::pathToUtf8(source_));
    if (options_.mode == EncryptMode::Copy && fs::exists(source_ / ".treecrypt", ec)) {
        util::throwError(
            "source contains the reserved .treecrypt metadata directory; move or rename it first");
    }
    if (options_.mode == EncryptMode::Copy) {
        if (source_ == encrypted_root_) util::throwError("source and destination are the same");
        if (util::pathIsWithin(encrypted_root_, source_)) {
            util::throwError("destination must not be inside the source tree");
        }
        if (util::pathIsWithin(source_, encrypted_root_)) {
            util::throwError("source must not be inside the destination tree");
        }
        util::ensureDirectory(encrypted_root_, false);
        if (!options_.incremental && !options_.overwrite_output) {
            for (const auto& entry : fs::directory_iterator(encrypted_root_, ec)) {
                if (ec) break;
                if (entry.path().filename() == ".treecrypt") continue;
                util::throwError(
                    "destination is not empty: " + util::pathToUtf8(entry.path()) +
                    " (use --overwrite or a fresh destination)");
            }
        }
    } else {
        if (source_ != encrypted_root_) util::throwError("in-place mode requires destination == source");
        // The only entries permitted in the metadata directory are our own.
        const fs::path meta = source_ / ".treecrypt";
        for (const auto& entry : fs::directory_iterator(meta, ec)) {
            if (ec) break;
            const std::string name = entry.path().filename().string();
            if (name == "treecrypt.db" || name == "treecrypt.db-wal" ||
                name == "treecrypt.db-shm" || name == "parts") {
                continue;
            }
            util::throwError(
                "refusing in-place encryption: .treecrypt contains a non-TreeCrypt entry: " +
                util::pathToUtf8(entry.path()));
        }
    }

    const fs::path expected_db = util::weaklyCanonical(conventionalDatabasePath(encrypted_root_));
    if (util::weaklyCanonical(impl_.db_path) != expected_db) {
        util::throwError(
            "vault database is not at the conventional location for this tree: " +
            util::pathToUtf8(impl_.db_path));
    }
    if (!impl_.unlocked) util::throwError("vault is locked");

    if (!options_.incremental) {
        if (queryCount(impl_.db, "SELECT COUNT(*) FROM dirs") > 1 ||
            queryCount(impl_.db, "SELECT COUNT(*) FROM archives") > 0 ||
            queryCount(impl_.db, "SELECT COUNT(*) FROM entries") > 0) {
            util::throwError("vault already contains data; use incremental mode for adding files");
        }
    }
    if (options_.mode == EncryptMode::InPlace) {
        // Root metadata is the only permitted non-encrypted entry besides the
        // source tree itself before processing.
        if (!fs::is_directory(encrypted_root_ / ".treecrypt", ec)) {
            util::throwError("vault metadata directory is missing");
        }
    }

    zip_holder_ = std::make_unique<SevenZip>(SevenZip::locate(options_.seven_zip));
    std::string version;
    if (!isSevenZipUsable(zip_holder_->executable(), &version)) {
        util::throwError("7-Zip executable is not usable: " + util::pathToUtf8(zip_holder_->executable()));
    }
    zip_ = zip_holder_.get();
    next_part_ = static_cast<int>(queryCount(impl_.db, "SELECT COALESCE(MAX(seq),0)+1 FROM parts"));
    if (next_part_ < 1) next_part_ = 1;
}

void Encryptor::report(Phase phase, const std::string& current) {
    if (!progress_) return;
    Progress p;
    p.phase = phase;
    p.bytes_done = bytes_done_;
    p.bytes_total = total_bytes_;
    p.files_done = files_done_;
    p.files_total = total_files_;
    p.current = current;
    if (!progress_(p)) util::throwError("operation canceled by progress callback");
}

bool Encryptor::directoryNameTaken(int64_t parent_id, const std::string& name) const {
    Stmt stmt(impl_.db, "SELECT 1 FROM dirs WHERE parent_id=?1 AND enc_name=?2");
    stmt.bind(1, parent_id);
    stmt.bind(2, name);
    return stmt.step();
}

bool Encryptor::archiveNameTaken(int64_t dir_id, const std::string& name) const {
    Stmt stmt(impl_.db, "SELECT 1 FROM archives WHERE dir_id=?1 AND (enc_name=?2 OR sidecar_name=?2)");
    stmt.bind(1, dir_id);
    stmt.bind(2, name);
    return stmt.step();
}

std::string Encryptor::uniqueDirName(int64_t parent_id) const {
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::string name = util::randomAlnum(28);
        if (directoryNameTaken(parent_id, name)) continue;
        bool exists = false;
        if (options_.mode == EncryptMode::Copy) {
            // The caller checks the eventual target; names are checked against
            // the destination branch below.
            exists = false;
        }
        if (!exists) return name;
    }
    util::throwError("could not allocate a unique encrypted directory name");
}

std::string Encryptor::uniqueArchiveName(int64_t dir_id) const {
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::string name = util::randomAlnum(28) + ".7z";
        if (archiveNameTaken(dir_id, name)) continue;
        return name;
    }
    util::throwError("could not allocate a unique encrypted archive name");
}

bool Encryptor::existingEntryStats(const std::string& rel, uint64_t* size, int64_t* mtime_ns) const {
    const auto idx = impl_.indexOf(rel);
    Stmt stmt(impl_.db, "SELECT size,mtime_ns FROM entries WHERE path_index=?1 AND superseded=0");
    stmt.bind(1, std::vector<uint8_t>(idx.begin(), idx.end()));
    if (!stmt.step()) return false;
    if (size) *size = static_cast<uint64_t>(stmt.columnInt64(0));
    if (mtime_ns) *mtime_ns = stmt.columnInt64(1);
    return true;
}

size_t Encryptor::createOrReuseDirectory(
    size_t parent_index,
    const fs::path& abs,
    const std::string& rel,
    uint32_t mode,
    int64_t mtime_ns) {
    ScanDir dir;
    dir.abs = abs;
    dir.rel = rel;
    dir.mode = mode;
    dir.mtime_ns = mtime_ns;
    dir.parent = parent_index;
    if (parent_index != static_cast<size_t>(-1)) {
        dir.parent = parent_index;
    }

    std::optional<DirRow> existing;
    if (options_.incremental) {
        existing = impl_.dirByPath(rel);
    }
    if (existing) {
        if (!existing->enc_name.empty() && !util::isSafeComponent(existing->enc_name)) {
            util::throwError("invalid encrypted directory name in vault");
        }
        dir.db_id = existing->id;
        dir.enc_name = existing->enc_name;
        dir.existing = true;
        dir.enc_rel = parent_index == static_cast<size_t>(-1)
                          ? std::string()
                          : (existing->enc_rel_path);
        if (parent_index != static_cast<size_t>(-1)) {
            // Recompute from the in-memory tree so a moved vault is consistent.
            const ScanDir& parent = dirs_[parent_index];
            dir.enc_rel = parent.enc_rel.empty() ? dir.enc_name : parent.enc_rel + "/" + dir.enc_name;
        }
    } else {
        dir.enc_name = uniqueDirName(
            parent_index == static_cast<size_t>(-1) ? 0 : dirs_[parent_index].db_id);
        const int64_t parent_id =
            parent_index == static_cast<size_t>(-1) ? 0 : dirs_[parent_index].db_id;
        dir.db_id = impl_.insertDir(
            parent_id, dir.enc_name, util::pathToUtf8(abs.filename()), rel, mode, mtime_ns);
        dir.enc_rel = parent_index == static_cast<size_t>(-1)
                          ? std::string()
                          : (dirs_[parent_index].enc_rel.empty()
                                 ? dir.enc_name
                                 : dirs_[parent_index].enc_rel + "/" + dir.enc_name);
    }

    if (options_.mode == EncryptMode::Copy) {
        const fs::path destination = encrypted_root_ / util::relFromUtf8(dir.enc_rel);
        std::error_code ec;
        if (fs::exists(destination, ec) && !fs::is_directory(destination, ec)) {
            util::throwError("encrypted output path is occupied: " + util::pathToUtf8(destination));
        }
        util::ensureDirectory(destination, false);
    }
    return dir_index_push(std::move(dir));
}

size_t Encryptor::dir_index_push(ScanDir&& dir) {
    dirs_.push_back(std::move(dir));
    return dirs_.size() - 1;
}

void Encryptor::scanDirectory(size_t dir_index) {
    const ScanDir& dir = dirs_[dir_index];
    const fs::path abs = dir.abs;
    const std::string rel = dir.rel;
    std::vector<fs::directory_entry> entries;
    std::error_code ec;
    fs::directory_iterator it(abs, ec);
    if (ec) util::throwError("cannot read directory " + util::pathToUtf8(abs) + ": " + ec.message());
    for (const auto& entry : it) {
        entries.push_back(entry);
    }
    std::sort(entries.begin(), entries.end(), [](const fs::directory_entry& a, const fs::directory_entry& b) {
        return a.path().filename().native() < b.path().filename().native();
    });

    for (const auto& entry : entries) {
        const fs::path entry_abs = entry.path();
        const std::string name = util::pathToUtf8(entry_abs.filename());
        if (rel.empty() && name == ".treecrypt") continue;
        std::error_code type_ec;
        const fs::file_status sym_status = entry.symlink_status(type_ec);
        if (type_ec) util::throwError("cannot stat " + util::pathToUtf8(entry_abs));
        if (fs::is_symlink(sym_status)) {
            unsupported_in_source_ = true;
            result_.warnings.push_back("skipped symlink: " + util::pathToUtf8(entry_abs));
            continue;
        }
        if (fs::is_directory(sym_status)) {
            const std::string child_rel = joinRel(rel, name);
            const auto meta = util::statPath(entry_abs);
            const size_t child = createOrReuseDirectory(
                dir_index, entry_abs, child_rel, meta ? meta->mode : 0755,
                meta ? meta->mtime_ns : 0);
            dirs_[dir_index].children.push_back(child);
            scanDirectory(child);
            continue;
        }
        if (!fs::is_regular_file(sym_status)) {
            unsupported_in_source_ = true;
            result_.warnings.push_back("skipped special file: " + util::pathToUtf8(entry_abs));
            continue;
        }
        const auto meta = util::statPath(entry_abs);
        if (!meta) util::throwError("cannot stat " + util::pathToUtf8(entry_abs));
        if (options_.settle_seconds > 0) {
            const int64_t age_ns = util::nowNs() - meta->mtime_ns;
            if (age_ns >= 0 && age_ns < static_cast<int64_t>(options_.settle_seconds) * 1000000000ll) {
                result_.warnings.push_back("deferred recently modified file: " + util::pathToUtf8(entry_abs));
                continue;
            }
        }
        const std::string child_rel = joinRel(rel, name);
        if (options_.incremental) {
            uint64_t old_size = 0;
            int64_t old_mtime = 0;
            if (existingEntryStats(child_rel, &old_size, &old_mtime) &&
                old_size == meta->size && old_mtime == meta->mtime_ns) {
                continue;
            }
        }
        FileItem file;
        file.abs = entry_abs;
        file.name = name;
        file.rel = child_rel;
        file.size = meta->size;
        file.mtime_ns = meta->mtime_ns;
        file.mode = meta->mode;
        dirs_[dir_index].files.push_back(std::move(file));
        ++total_files_;
        total_bytes_ += meta->size;
    }
}

void Encryptor::scan() {
    std::error_code ec;
    auto root_row = impl_.dirByPath("");
    if (!root_row) util::throwError("vault is missing its root directory row");
    ScanDir root;
    root.abs = source_;
    root.rel = "";
    root.db_id = root_row->id;
    root.enc_name = "";
    root.enc_rel = "";
    root.parent = static_cast<size_t>(-1);
    root.mode = root_row->mode;
    root.mtime_ns = root_row->mtime_ns;
    dirs_.push_back(std::move(root));
    scanDirectory(0);
    if (options_.mode == EncryptMode::InPlace && unsupported_in_source_) {
        util::throwError(
            "in-place encryption cannot proceed: the source contains symlinks or special files "
            "that would be left in plaintext");
    }
}

void Encryptor::buildGroups() {
    for (size_t dir_index = 0; dir_index < dirs_.size(); ++dir_index) {
        const auto& dir = dirs_[dir_index];
        if (dir.files.empty()) continue;
        std::vector<FileItem> large;
        std::vector<FileItem> small;
        for (const auto& file : dir.files) {
            if (file.size >= options_.solo_threshold) large.push_back(file);
            else small.push_back(file);
        }
        std::sort(large.begin(), large.end(), [](const FileItem& a, const FileItem& b) {
            if (a.size != b.size) return a.size > b.size;
            return a.rel < b.rel;
        });
        for (auto& file : large) {
            Group group;
            group.dir_index = dir_index;
            group.source_bytes = file.size;
            group.files.push_back(std::move(file));
            groups_.push_back(std::move(group));
        }
        std::sort(small.begin(), small.end(), [](const FileItem& a, const FileItem& b) {
            if (a.size != b.size) return a.size > b.size;
            return a.rel < b.rel;
        });
        struct Bin {
            uint64_t bytes = 0;
            size_t names = 0;
            std::vector<FileItem> files;
        };
        std::vector<Bin> bins;
        for (auto& file : small) {
            const size_t name_bytes = file.name.size() + 1;
            Bin* target = nullptr;
            for (auto& bin : bins) {
                if (bin.files.size() >= kMaxFilesPerArchive) continue;
                if (bin.bytes + file.size > options_.group_limit) continue;
                if (bin.names + name_bytes > kMaxCommandLineBytes) continue;
                target = &bin;
                break;
            }
            if (!target) {
                bins.emplace_back();
                target = &bins.back();
            }
            target->bytes += file.size;
            target->names += name_bytes;
            target->files.push_back(std::move(file));
        }
        for (auto& bin : bins) {
            Group group;
            group.dir_index = dir_index;
            group.files = std::move(bin.files);
            group.source_bytes = bin.bytes;
            groups_.push_back(std::move(group));
        }
    }
}

fs::path Encryptor::archiveTargetDirectory(const ScanDir& dir) const {
    if (options_.mode == EncryptMode::InPlace) return dir.abs;
    return encrypted_root_ / util::relFromUtf8(dir.enc_rel);
}

void Encryptor::removeGroupOutputs(const PendingArchive& pending) {
    std::error_code ec;
    if (!pending.final_path.empty()) fs::remove(pending.final_path, ec);
    if (!pending.sidecar_path.empty()) fs::remove(pending.sidecar_path, ec);
    if (!pending.sidecar_temp.empty()) fs::remove(pending.sidecar_temp, ec);
}

void Encryptor::commitArchive(
    const ScanDir& dir,
    const std::vector<FileItem>& files,
    uint64_t source_bytes,
    PendingArchive& pending,
    int part_seq) {
    std::vector<int64_t> new_entry_ids;
    impl_.begin();
    try {
        const int64_t archive_id = impl_.insertArchive(
            dir.db_id, pending.enc_name, pending.password, pending.size, pending.sha256,
            source_bytes, static_cast<uint32_t>(files.size()), part_seq, util::nowNs());
        if (pending.verified) {
            impl_.setArchiveVerified(archive_id, true, false);
        }
        if (pending.sidecar_size > 0 && !pending.sidecar_name.empty()) {
            impl_.setArchiveSidecar(
                archive_id, pending.sidecar_name, pending.sidecar_size, pending.sidecar_sha256);
        }
        for (const auto& file : files) {
            new_entry_ids.push_back(impl_.insertEntry(
                archive_id, dir.db_id, file.name, file.rel, file.size, file.mtime_ns, file.mode,
                file.sha256, true));
        }
        for (const auto& file : files) {
            impl_.supersedePath(file.rel);
        }
        for (int64_t id : new_entry_ids) impl_.setEntryCurrent(id);
        impl_.addPartStats(part_seq, pending.size + pending.sidecar_size, source_bytes, 1);
        impl_.commit();
    } catch (...) {
        impl_.rollback();
        throw;
    }
    pending.final_path.clear();
    pending.sidecar_path.clear();
    pending.sidecar_temp.clear();
    (void)new_entry_ids;
}

void Encryptor::processGroup(const Group& group) {
    if (group.files.empty()) return;
    const ScanDir& dir = dirs_[group.dir_index];
    const fs::path target_dir = archiveTargetDirectory(dir);
    std::error_code ec;
    util::ensureDirectory(target_dir, false);

    // Hash all source files before touching the archive. This hash is stored in
    // the vault and checked on extraction.
    std::vector<FileItem> files = group.files;
    for (auto& file : files) {
        report(Phase::Hashing, file.rel);
        const auto before = util::statPath(file.abs);
        if (!before) util::throwError("source file disappeared during encryption: " + util::pathToUtf8(file.abs));
        if (before->size != file.size || before->mtime_ns != file.mtime_ns) {
            util::throwError("source file changed during encryption: " + util::pathToUtf8(file.abs));
        }
        file.sha256 = util::sha256File(file.abs);
        const auto after = util::statPath(file.abs);
        if (!after || after->size != before->size || after->mtime_ns != before->mtime_ns) {
            util::throwError("source file changed while hashing: " + util::pathToUtf8(file.abs));
        }
    }

    const std::string enc_name = uniqueArchiveName(dir.db_id);
    const std::string temp_name = makeTempName(".tc-tmp-", ".7z");
    const fs::path temp_path = target_dir / temp_name;
    TempFileGuard temp_guard(temp_path);
    PendingArchive pending;
    pending.enc_name = enc_name;
    pending.final_path = target_dir / enc_name;
    pending.password = crypto::generateArchivePassword();

    std::vector<std::string> names;
    names.reserve(files.size());
    for (const auto& file : files) names.push_back(file.name);

    report(Phase::Archiving, group.files.front().rel);
    zip_->add(
        dir.abs, temp_path, names, pending.password, options_.compression_level, options_.threads);
    if (options_.verify_archives) {
        zip_->test(temp_path, pending.password);
        const auto listed = zip_->list(temp_path, pending.password);
        std::unordered_set<std::string> expected(names.begin(), names.end());
        for (const auto& item : listed) expected.erase(item);
        if (!expected.empty()) {
            util::throwError("archive verification failed: one or more source files were not stored");
        }
        pending.verified = true;
    }

    const auto final_meta = util::statPath(temp_path);
    if (!final_meta || !final_meta->regular) util::throwError("created archive is missing");
    pending.size = final_meta->size;
    pending.sha256 = util::sha256File(temp_path);
    for (const auto& file : files) {
        const auto now_meta = util::statPath(file.abs);
        if (!now_meta || now_meta->size != file.size || now_meta->mtime_ns != file.mtime_ns) {
            util::throwError("source file changed while it was archived: " + util::pathToUtf8(file.abs));
        }
    }

    if (fs::exists(pending.final_path, ec)) {
        util::throwError("encrypted archive name collision: " + util::pathToUtf8(pending.final_path));
    }
    fs::rename(temp_path, pending.final_path, ec);
    if (ec) util::throwError("cannot install archive: " + ec.message());
    temp_guard.release();
    util::fsyncFile(pending.final_path);
    util::fsyncDirectory(target_dir);
    util::setPathMode(pending.final_path, 0644);

    if (options_.sidecar_max_bytes > 0 && pending.size <= options_.sidecar_max_bytes) {
        try {
            for (int attempt = 0; attempt < 100; ++attempt) {
                pending.sidecar_name = util::randomAlnum(28) + ".7z";
                if (pending.sidecar_name == enc_name) continue;
                if (archiveNameTaken(dir.db_id, pending.sidecar_name)) continue;
                pending.sidecar_path = target_dir / pending.sidecar_name;
                if (!fs::exists(pending.sidecar_path, ec)) break;
            }
            if (pending.sidecar_name.empty()) util::throwError("could not allocate a sidecar name");
            pending.sidecar_temp = target_dir / makeTempName(".tc-side-", ".7z");
            TempFileGuard side_guard(pending.sidecar_temp);
            util::copyFileDurable(pending.final_path, pending.sidecar_temp);
            pending.sidecar_size = fs::file_size(pending.sidecar_temp, ec);
            if (ec) util::throwError("cannot stat sidecar");
            pending.sidecar_sha256 = util::sha256File(pending.sidecar_temp);
            if (pending.sidecar_sha256 != pending.sha256) {
                util::throwError("sidecar copy is not identical to its primary archive");
            }
            if (fs::exists(pending.sidecar_path, ec)) {
                util::throwError("sidecar name collision");
            }
            fs::rename(pending.sidecar_temp, pending.sidecar_path, ec);
            if (ec) util::throwError("cannot install sidecar: " + ec.message());
            side_guard.release();
            pending.sidecar_temp.clear();
            util::fsyncFile(pending.sidecar_path);
            util::fsyncDirectory(target_dir);
            pending.sidecar_verified = true;
        } catch (const std::exception& ex) {
            result_.warnings.push_back(std::string("sidecar copy failed: ") + ex.what());
            if (!pending.sidecar_temp.empty()) {
                fs::remove(pending.sidecar_temp, ec);
                pending.sidecar_temp.clear();
            }
            if (!pending.sidecar_path.empty()) {
                fs::remove(pending.sidecar_path, ec);
                pending.sidecar_path.clear();
            }
            pending.sidecar_size = 0;
            pending.sidecar_name.clear();
            pending.sidecar_verified = false;
        }
    }

    const uint64_t output_bytes = pending.size + pending.sidecar_size;
    if (options_.part_max_bytes > 0 && current_part_ != 0 && !groups_.empty() &&
        part_bytes_ + output_bytes > options_.part_max_bytes && part_bytes_ > 0) {
        finalizePart();
    }
    if (current_part_ == 0) {
        current_part_ = next_part_++;
        part_bytes_ = 0;
        impl_.ensurePart(current_part_, util::nowNs());
    }
    const int this_part = current_part_;

    try {
        commitArchive(dir, files, group.source_bytes, pending, this_part);
    } catch (...) {
        removeGroupOutputs(pending);
        throw;
    }

    part_bytes_ += output_bytes;
    ++result_.archives;
    if (pending.sidecar_size > 0) ++result_.sidecars;
    result_.files += files.size();
    result_.source_bytes += group.source_bytes;
    result_.archive_bytes += output_bytes;
    files_done_ += files.size();
    bytes_done_ += group.source_bytes;
    report(Phase::Archiving);

    if (options_.mode == EncryptMode::InPlace) {
        for (const auto& file : files) {
            if (options_.shred_source) {
                util::secureEraseFile(file.abs);
            } else {
                fs::remove(file.abs, ec);
                if (ec) util::throwError("cannot remove source file after encryption: " + ec.message());
            }
        }
    }

    if (options_.part_max_bytes > 0 && part_bytes_ >= options_.part_max_bytes) {
        finalizePart();
    }
}

void Encryptor::finalizePart() {
    if (current_part_ == 0) return;
    const auto archives = impl_.archivesForPart(current_part_);
    if (archives.empty()) {
        current_part_ = 0;
        part_bytes_ = 0;
        return;
    }
    uint64_t source_bytes = 0;
    uint64_t archive_bytes = 0;
    std::string json;
    json.reserve(1024 + archives.size() * 256);
    json += "{\n  \"format\": \"treecrypt-part-v1\",\n";
    json += "  \"part\": " + std::to_string(current_part_) + ",\n";
    json += "  \"created_ns\": " + std::to_string(util::nowNs()) + ",\n";
    json += "  \"archive_count\": " + std::to_string(archives.size()) + ",\n";
    json += "  \"files\": [\n";
    bool first = true;
    std::unordered_map<int64_t, const DirInfo*> dir_map;
    auto dirs = vault_.listDirs();
    for (const auto& dir : dirs) dir_map[dir.id] = &dir;
    for (const auto& archive : archives) {
        auto it = dir_map.find(archive.dir_id);
        if (it == dir_map.end()) util::throwError("archive refers to missing directory");
        const std::string dir_path = it->second->encrypted_rel_path;
        const std::string primary =
            dir_path.empty() ? archive.enc_name : dir_path + "/" + archive.enc_name;
        source_bytes += archive.source_bytes;
        archive_bytes += archive.size + archive.sidecar_size;
        auto add_file = [&](const std::string& role, const std::string& path, uint64_t size,
                            const std::array<uint8_t, 32>& sha) {
            if (!first) json += ",\n";
            first = false;
            json += "    {\"role\": \"" + role + "\", \"path\": \"" + util::jsonEscape(path) +
                    "\", \"size\": " + std::to_string(size) + ", \"sha256\": \"" +
                    util::toHex(sha.data(), sha.size()) + "\"}";
        };
        add_file("primary", primary, archive.size, archive.sha256);
        if (!archive.sidecar_name.empty()) {
            const std::string side = dir_path.empty()
                                        ? archive.sidecar_name
                                        : dir_path + "/" + archive.sidecar_name;
            add_file("sidecar", side, archive.sidecar_size, archive.sidecar_sha256);
        }
    }
    json += "\n  ],\n";
    json += "  \"source_bytes\": " + std::to_string(source_bytes) + ",\n";
    json += "  \"archive_bytes\": " + std::to_string(archive_bytes) + "\n}\n";

    const fs::path parts_dir = encrypted_root_ / ".treecrypt" / "parts";
    util::ensureDirectory(parts_dir, true);
    char name_buf[64];
    std::snprintf(name_buf, sizeof(name_buf), "part-%06d.json", current_part_);
    const fs::path manifest_abs = parts_dir / name_buf;
    const std::string manifest_rel = ".treecrypt/parts/" + std::string(name_buf);
    util::atomicWriteFile(manifest_abs, json, 0600);
    const int64_t now = util::nowNs();
    impl_.setPartReady(current_part_, manifest_rel, now);

    PartInfo info;
    info.seq = current_part_;
    info.status = "ready";
    info.archive_bytes = archive_bytes;
    info.source_bytes = source_bytes;
    info.archive_count = static_cast<uint32_t>(archives.size());
    info.manifest = manifest_abs;
    info.created_ns = now;
    info.completed_ns = now;
    ++result_.parts;
    report(Phase::PartReady, util::pathToUtf8(manifest_abs));
    if (on_part_) on_part_(info);
    current_part_ = 0;
    part_bytes_ = 0;
}

void Encryptor::renameInPlace() {
    if (options_.mode != EncryptMode::InPlace) return;
    std::error_code ec;
    for (size_t i = dirs_.size(); i-- > 0;) {
        const ScanDir& dir = dirs_[i];
        if (dir.parent == static_cast<size_t>(-1)) continue;
        const ScanDir& parent = dirs_[dir.parent];
        const fs::path target = parent.abs / util::pathFromUtf8(dir.enc_name);
        if (fs::exists(target, ec)) {
            util::throwError("encrypted directory name collision: " + util::pathToUtf8(target));
        }
        fs::rename(dir.abs, target, ec);
        if (ec) util::throwError("cannot rename directory in place: " + ec.message());
    }
}

void Encryptor::runInternal() {
    validate();
    report(Phase::Scanning);
    scan();
    buildGroups();
    report(Phase::Scanning);
    for (const auto& group : groups_) processGroup(group);
    finalizePart();
    renameInPlace();
    impl_.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    report(Phase::Finished);
}

EncryptResult encryptTree(
    Vault& vault,
    const fs::path& source,
    const fs::path& encrypted_root,
    const EncryptOptions& options,
    const ProgressFn& progress,
    const PartFn& on_part,
    std::string* error) {
    Encryptor encryptor(vault, source, encrypted_root, options, progress, on_part);
    EncryptResult result = encryptor.run();
    if (error) *error = result.error;
    return result;
}

} // namespace treecrypt
