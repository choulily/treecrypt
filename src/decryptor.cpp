#include <sodium.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

#include "sevenzip.h"
#include "treecrypt/treecrypt.h"
#include "util.h"
#include "vault_internal.h"

namespace treecrypt {

namespace fs = std::filesystem;

namespace {

struct TempTree {
    fs::path path;
    ~TempTree() {
        if (path.empty()) return;
        std::error_code ec;
        // Clear read-only bits left by an archive before recursive removal.
        for (auto it = fs::recursive_directory_iterator(path, ec);
             !ec && it != fs::recursive_directory_iterator(); ++it) {
            std::error_code ignored;
            fs::permissions(
                it->path(), fs::perms::owner_all, fs::perm_options::add, ignored);
        }
        fs::remove_all(path, ec);
    }
};

size_t depthOf(const std::string& rel) {
    if (rel.empty()) return 0;
    return static_cast<size_t>(std::count(rel.begin(), rel.end(), '/')) + 1;
}

void ensureNoSymlinkComponents(const fs::path& root, const fs::path& target) {
    util::requireSafeOutputPath(root, target);
    fs::path current = root;
    std::error_code ec;
    fs::path relative = target.lexically_relative(root);
    for (const auto& part : relative) {
        if (part.empty() || part == ".") continue;
        current /= part;
        const auto status = fs::symlink_status(current, ec);
        if (ec && ec != std::errc::no_such_file_or_directory) {
            util::throwError("cannot inspect output path: " + util::pathToUtf8(current));
        }
        if (!ec) {
            if (fs::is_symlink(status)) {
                util::throwError("refusing to write through a symlink: " + util::pathToUtf8(current));
            }
            if (current != target && !fs::is_directory(status)) {
                util::throwError("output parent is not a directory: " + util::pathToUtf8(current));
            }
        }
        ec.clear();
    }
}

void ensureDirectorySafe(const fs::path& root, const std::string& rel_dir) {
    if (rel_dir.empty()) {
        util::ensureDirectory(root, false);
        return;
    }
    const fs::path target = util::safeJoin(root, rel_dir);
    // Check every existing component before creating any new ones.
    fs::path current = root;
    std::error_code ec;
    for (const auto& part : util::relFromUtf8(rel_dir)) {
        current /= part;
        const auto status = fs::symlink_status(current, ec);
        if (!ec) {
            if (fs::is_symlink(status)) util::throwError("symlink in output path: " + util::pathToUtf8(current));
            if (!fs::is_directory(status)) util::throwError("output path component is not a directory");
        } else {
            ec.clear();
            fs::create_directory(current, ec);
            if (ec) util::throwError("cannot create output directory: " + util::pathToUtf8(current));
        }
    }
    (void)target;
}

void verifyExtractedFile(
    const fs::path& path,
    const FileInfo& file) {
    const auto meta = util::statPath(path);
    if (!meta || !meta->regular || meta->symlink) {
        util::throwError("extracted entry is not a regular file: " + file.name);
    }
    if (meta->size != file.size) util::throwError("extracted file size mismatch: " + file.rel_path);
    const auto hash = util::sha256File(path);
    if (hash != file.sha256) util::throwError("extracted file hash mismatch: " + file.rel_path);
}

void installExtractedFile(
    const fs::path& extracted,
    const fs::path& output_root,
    const FileInfo& file,
    const DecryptOptions& options) {
    const fs::path destination = util::safeJoin(output_root, file.rel_path);
    ensureDirectorySafe(output_root, file.rel_path.find('/') == std::string::npos
                                          ? std::string()
                                          : file.rel_path.substr(0, file.rel_path.rfind('/')));
    ensureNoSymlinkComponents(output_root, destination);
    std::error_code ec;
    const auto status = fs::symlink_status(destination, ec);
    if (!ec && fs::exists(status)) {
        if (!options.overwrite) {
            util::throwError("output already exists (use overwrite): " + util::pathToUtf8(destination));
        }
        if (fs::is_symlink(status)) {
            util::throwError("refusing to overwrite a symlink: " + util::pathToUtf8(destination));
        }
        fs::remove(destination, ec);
        if (ec) util::throwError("cannot replace output file: " + util::pathToUtf8(destination));
    }
    fs::rename(extracted, destination, ec);
    if (ec) {
        // Fall back to a durable copy for filesystems/AV filters that reject
        // rename across a directory boundary.
        util::copyFileDurable(extracted, destination);
        fs::remove(extracted, ec);
        if (ec) {
            std::error_code ignored;
            fs::remove(destination, ignored);
            util::throwError("cannot install decrypted file: " + util::pathToUtf8(destination));
        }
    }
    util::setPathMode(destination, file.mode & 0777);
    if (options.restore_times) util::setFileMtimeNs(destination, file.mtime_ns);
}

} // namespace

class Decryptor {
public:
    Decryptor(Vault& vault, fs::path output_root, DecryptOptions options, ProgressFn progress)
        : vault_(vault),
          impl_(*vault.impl_),
          output_root_(std::move(output_root)),
          options_(std::move(options)),
          progress_(std::move(progress)) {}

    DecryptResult decryptPaths(const std::vector<std::string>& rel_paths) {
        result_.ok = false;
        try {
            prepare();
            std::vector<FileInfo> selected;
            std::unordered_set<int64_t> seen;
            for (const auto& raw : rel_paths) {
                const std::string rel = util::normalizeRelInput(raw);
                auto file = vault_.findFile(rel);
                if (!file) {
                    result_.failures.push_back("file not found in vault: " + rel);
                    continue;
                }
                if (!seen.insert(file->id).second) continue;
                selected.push_back(std::move(*file));
            }
            if (selected.empty()) {
                if (result_.failures.empty()) result_.failures.push_back("no files selected");
                result_.error = "nothing was decrypted";
                return result_;
            }
            total_bytes_ = 0;
            for (const auto& file : selected) total_bytes_ += file.size;
            total_files_ = selected.size();
            if (!extractSelection(selected)) {
                result_.error = "one or more files failed to decrypt";
                return result_;
            }
            result_.ok = result_.failures.empty();
            if (!result_.ok) result_.error = "one or more files failed to decrypt";
            return result_;
        } catch (const std::exception& ex) {
            result_.error = ex.what();
            result_.ok = false;
            return result_;
        }
    }

    DecryptResult decryptAll() {
        result_.ok = false;
        try {
            prepare();
            const auto dirs = vault_.listDirs();
            // Create the original directory tree, including empty directories.
            std::vector<DirInfo> sorted = dirs;
            std::sort(sorted.begin(), sorted.end(), [](const DirInfo& a, const DirInfo& b) {
                return depthOf(a.rel_path) < depthOf(b.rel_path);
            });
            for (const auto& dir : sorted) {
                ensureDirectorySafe(output_root_, dir.rel_path);
            }
            auto files = vault_.listFiles();
            total_files_ = files.size();
            total_bytes_ = 0;
            for (const auto& file : files) total_bytes_ += file.size;
            if (!files.empty() && !extractSelection(files)) {
                result_.error = "one or more files failed to decrypt";
                return result_;
            }
            // Restore directory metadata deepest-first, after file creation.
            std::sort(sorted.begin(), sorted.end(), [](const DirInfo& a, const DirInfo& b) {
                return depthOf(a.rel_path) > depthOf(b.rel_path);
            });
            for (const auto& dir : sorted) {
                const fs::path path = dir.rel_path.empty() ? output_root_ : util::safeJoin(output_root_, dir.rel_path);
                std::error_code ec;
                if (!fs::is_directory(path, ec)) continue;
                util::setPathMode(path, dir.mode & 0777);
                if (options_.restore_times) util::setFileMtimeNs(path, dir.mtime_ns);
            }
            result_.ok = result_.failures.empty();
            if (!result_.ok) result_.error = "one or more files failed to decrypt";
            return result_;
        } catch (const std::exception& ex) {
            result_.error = ex.what();
            return result_;
        }
    }

private:
    Vault& vault_;
    Vault::Impl& impl_;
    fs::path output_root_;
    DecryptOptions options_;
    ProgressFn progress_;
    std::unique_ptr<SevenZip> zip_;
    std::vector<ArchiveInfo> archives_;
    std::unordered_map<int64_t, const ArchiveInfo*> archive_map_;
    DecryptResult result_;
    uint64_t total_bytes_ = 0;
    uint64_t total_files_ = 0;
    uint64_t bytes_done_ = 0;
    uint64_t files_done_ = 0;

    void prepare() {
        if (!impl_.unlocked) util::throwError("vault is locked");
        output_root_ = util::weaklyCanonical(output_root_);
        std::error_code ec;
        if (fs::exists(output_root_, ec) && !fs::is_directory(output_root_, ec)) {
            util::throwError("output path is not a directory: " + util::pathToUtf8(output_root_));
        }
        util::ensureDirectory(output_root_, false);
        archives_ = vault_.listArchives();
        archive_map_.clear();
        for (const auto& archive : archives_) archive_map_[archive.id] = &archive;
        zip_ = std::make_unique<SevenZip>(SevenZip::locate(options_.seven_zip));
    }

    void report(const std::string& current) {
        if (!progress_) return;
        Progress p;
        p.phase = Phase::Decrypting;
        p.bytes_done = bytes_done_;
        p.bytes_total = total_bytes_;
        p.files_done = files_done_;
        p.files_total = total_files_;
        p.current = current;
        if (!progress_(p)) util::throwError("operation canceled by progress callback");
    }

    bool primaryHashMatches(const ArchiveInfo& info, const fs::path& path) {
        std::error_code ec;
        if (!fs::is_regular_file(path, ec)) return false;
        const auto hash = util::sha256File(path);
        return hash == info.sha256;
    }

    bool sidecarHashMatches(const ArchiveInfo& info, const fs::path& path) {
        std::error_code ec;
        if (!fs::is_regular_file(path, ec)) return false;
        const auto hash = util::sha256File(path);
        return hash == info.sidecar_sha256;
    }

    struct ExtractedFile {
        const FileInfo* file = nullptr;
        fs::path path;
    };

    bool extractToTemp(
        const fs::path& archive,
        const fs::path& temp,
        const std::vector<const FileInfo*>& files,
        const std::string& password,
        std::vector<ExtractedFile>* extracted_files) {
        util::ensureDirectory(temp, true);
        zip_->extract(archive, password, temp);
        for (const FileInfo* file : files) {
            const fs::path extracted = util::safeJoin(temp, file->name);
            std::error_code exists_ec;
            const auto link_status = fs::symlink_status(extracted, exists_ec);
            if (exists_ec || !fs::is_regular_file(link_status)) {
                util::throwError("archive did not contain a regular expected entry: " + file->name);
            }
            verifyExtractedFile(extracted, *file);
            extracted_files->push_back({file, extracted});
        }
        return true;
    }

    void installExtracted(
        const std::vector<ExtractedFile>& extracted_files) {
        for (const auto& extracted : extracted_files) {
            report(extracted.file->rel_path);
            installExtractedFile(extracted.path, output_root_, *extracted.file, options_);
            ++files_done_;
            bytes_done_ += extracted.file->size;
            ++result_.files;
            result_.bytes += extracted.file->size;
        }
    }

    bool extractArchive(
        const ArchiveInfo& info,
        const std::vector<const FileInfo*>& files) {
        const fs::path root = vault_.encryptedRoot();
        const fs::path primary = util::safeJoin(root, info.encrypted_rel_path);
        fs::path sidecar;
        if (info.has_sidecar && !info.sidecar_rel_path.empty()) {
            sidecar = util::safeJoin(root, info.sidecar_rel_path);
        }

        if (options_.verify) {
            const bool primary_ok = primaryHashMatches(info, primary);
            bool sidecar_ok = false;
            if (!primary_ok && options_.use_sidecar && info.has_sidecar) {
                sidecar_ok = sidecarHashMatches(info, sidecar);
            }
            if (!primary_ok && !sidecar_ok) {
                util::throwError("archive integrity hash mismatch: " + info.encrypted_rel_path);
            }
        }

        const std::string password = impl_.passwordForArchive(info.id);
        std::vector<std::pair<fs::path, bool>> candidates;
        candidates.emplace_back(primary, true);
        if (options_.use_sidecar && info.has_sidecar && !sidecar.empty()) {
            candidates.emplace_back(sidecar, false);
        }

        std::string last_error;
        for (size_t i = 0; i < candidates.size(); ++i) {
            const bool primary_candidate = candidates[i].second;
            const fs::path& archive = candidates[i].first;
            std::error_code ec;
            if (!fs::is_regular_file(archive, ec)) {
                last_error = "archive file is missing: " + util::pathToUtf8(archive);
                continue;
            }
            TempTree temp;
            temp.path = output_root_ / (".treecrypt-tmp-" + util::randomAlnum(16));
            std::vector<ExtractedFile> extracted_files;
            try {
                if (options_.verify) {
                    if (primary_candidate && !primaryHashMatches(info, archive)) {
                        throw std::runtime_error("primary archive hash changed");
                    }
                    if (!primary_candidate && !sidecarHashMatches(info, archive)) {
                        throw std::runtime_error("sidecar archive hash changed");
                    }
                }
                extractToTemp(archive, temp.path, files, password, &extracted_files);
            } catch (const std::exception& ex) {
                last_error = ex.what();
                continue; // safe to try the sidecar: nothing was installed yet
            }
            // Extraction and content verification succeeded. Installation is
            // not retried on another copy: doing so could overwrite files or
            // mask a real output-path problem.
            installExtracted(extracted_files);
            impl_.setArchiveVerified(info.id, primary_candidate, !primary_candidate);
            if (!primary_candidate) {
                result_.warnings.push_back(
                    "primary archive failed; decrypted from sidecar: " + info.encrypted_rel_path);
            }
            return true;
        }
        util::throwError(last_error.empty() ? "cannot decrypt archive" : last_error);
        return false;
    }

    bool extractSelection(const std::vector<FileInfo>& files) {
        std::unordered_map<int64_t, std::vector<const FileInfo*>> by_archive;
        for (const auto& file : files) by_archive[file.archive_id].push_back(&file);
        std::vector<int64_t> order;
        order.reserve(by_archive.size());
        for (const auto& [archive_id, list] : by_archive) {
            (void)list;
            order.push_back(archive_id);
        }
        std::sort(order.begin(), order.end());
        for (int64_t archive_id : order) {
            auto it = archive_map_.find(archive_id);
            if (it == archive_map_.end()) {
                for (const auto* file : by_archive[archive_id]) {
                    result_.failures.push_back("missing archive record for " + file->rel_path);
                }
                continue;
            }
            try {
                extractArchive(*it->second, by_archive[archive_id]);
            } catch (const std::exception& ex) {
                for (const auto* file : by_archive[archive_id]) {
                    result_.failures.push_back(file->rel_path + ": " + ex.what());
                }
            }
        }
        if (!result_.failures.empty()) return false;
        report({});
        return true;
    }
};

DecryptResult decryptPaths(
    Vault& vault,
    const std::vector<std::string>& rel_paths,
    const fs::path& output_root,
    const DecryptOptions& options,
    const ProgressFn& progress,
    std::string* error) {
    Decryptor decryptor(vault, output_root, options, progress);
    auto result = decryptor.decryptPaths(rel_paths);
    if (error) *error = result.error;
    return result;
}

DecryptResult decryptAll(
    Vault& vault,
    const fs::path& output_root,
    const DecryptOptions& options,
    const ProgressFn& progress,
    std::string* error) {
    Decryptor decryptor(vault, output_root, options, progress);
    auto result = decryptor.decryptAll();
    if (error) *error = result.error;
    return result;
}

class Verifier {
public:
    Verifier(Vault& vault, ProgressFn progress)
        : vault_(vault), impl_(*vault.impl_), progress_(std::move(progress)) {}

    VerifyResult run(const std::vector<std::string>& only_paths) {
        result_.ok = false;
        try {
            if (!impl_.unlocked) util::throwError("vault is locked");
            auto archives = vault_.listArchives();
            archives_ = archives;
            for (const auto& archive : archives_) {
                path_map_[archive.encrypted_rel_path] = &archive;
                if (!archive.sidecar_rel_path.empty()) path_map_[archive.sidecar_rel_path] = &archive;
            }
            std::vector<const ArchiveInfo*> selected;
            if (only_paths.empty()) {
                for (const auto& archive : archives_) selected.push_back(&archive);
            } else {
                std::unordered_set<int64_t> added;
                for (auto raw : only_paths) {
                    std::string path = util::normalizeRelInput(raw);
                    auto it = path_map_.find(path);
                    if (it == path_map_.end()) {
                        ++result_.failed;
                        result_.errors.push_back("archive not found: " + raw);
                        continue;
                    }
                    if (added.insert(it->second->id).second) selected.push_back(it->second);
                }
            }
            zip_ = std::make_unique<SevenZip>(SevenZip::locate());
            total_ = selected.size();
            for (const ArchiveInfo* archive : selected) {
                verifyOne(*archive);
                ++done_;
                report(archive->encrypted_rel_path);
            }
            result_.ok = result_.failed == 0;
            return result_;
        } catch (const std::exception& ex) {
            result_.error = ex.what();
            result_.ok = false;
            return result_;
        }
    }

private:
    Vault& vault_;
    Vault::Impl& impl_;
    ProgressFn progress_;
    std::unique_ptr<SevenZip> zip_;
    std::vector<ArchiveInfo> archives_;
    std::unordered_map<std::string, const ArchiveInfo*> path_map_;
    VerifyResult result_;
    uint64_t total_ = 0;
    uint64_t done_ = 0;

    void report(const std::string& current) {
        if (!progress_) return;
        Progress p;
        p.phase = Phase::Verifying;
        p.files_done = done_;
        p.files_total = total_;
        p.current = current;
        if (!progress_(p)) util::throwError("operation canceled by progress callback");
    }

    fs::path archivePath(const std::string& rel) const {
        return util::safeJoin(vault_.encryptedRoot(), rel);
    }

    void checkArchive(const ArchiveInfo& info, const fs::path& path, bool primary) {
        ++result_.checked;
        std::error_code ec;
        if (!fs::is_regular_file(path, ec)) {
            ++result_.failed;
            result_.errors.push_back("missing " + std::string(primary ? "primary" : "sidecar") +
                                     " archive: " + (primary ? info.encrypted_rel_path : info.sidecar_rel_path));
            return;
        }
        const auto hash = util::sha256File(path);
        const auto& expected = primary ? info.sha256 : info.sidecar_sha256;
        if (hash != expected) {
            ++result_.failed;
            result_.errors.push_back("hash mismatch: " + (primary ? info.encrypted_rel_path : info.sidecar_rel_path));
            return;
        }
        const std::string password = impl_.passwordForArchive(info.id);
        zip_->test(path, password);
        impl_.setArchiveVerified(info.id, primary, !primary);
    }

    void verifyOne(const ArchiveInfo& archive) {
        try {
            checkArchive(archive, archivePath(archive.encrypted_rel_path), true);
        } catch (const std::exception& ex) {
            ++result_.failed;
            result_.errors.push_back(archive.encrypted_rel_path + ": " + ex.what());
        }
        if (archive.has_sidecar) {
            try {
                checkArchive(archive, archivePath(archive.sidecar_rel_path), false);
            } catch (const std::exception& ex) {
                ++result_.failed;
                result_.errors.push_back(archive.sidecar_rel_path + ": " + ex.what());
            }
        }
    }
};

VerifyResult verifyAll(
    Vault& vault,
    const ProgressFn& progress,
    std::string* error) {
    Verifier verifier(vault, progress);
    auto result = verifier.run({});
    if (error) *error = result.error;
    return result;
}

VerifyResult verifyArchives(
    Vault& vault,
    const std::vector<std::string>& archive_rel_paths,
    const ProgressFn& progress,
    std::string* error) {
    Verifier verifier(vault, progress);
    auto result = verifier.run(archive_rel_paths);
    if (error) *error = result.error;
    return result;
}

} // namespace treecrypt
