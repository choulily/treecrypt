#include <sodium.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef _WIN32
#  include <sys/stat.h>
#endif

#include "crypto.h"
#include "treecrypt/treecrypt.h"
#include "util.h"

namespace fs = std::filesystem;
using namespace treecrypt;

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        ++g_checks;                                                                  \
        if (!(cond)) {                                                               \
            ++g_failures;                                                            \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  " << #cond << "\n"; \
        }                                                                            \
    } while (0)

#define CHECK_THROW(expr)                                                            \
    do {                                                                             \
        ++g_checks;                                                                  \
        bool threw = false;                                                          \
        try {                                                                        \
            (void)(expr);                                                            \
        } catch (...) {                                                              \
            threw = true;                                                            \
        }                                                                            \
        if (!threw) {                                                                \
            ++g_failures;                                                            \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  expected throw: " << #expr << "\n"; \
        }                                                                            \
    } while (0)

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("treecrypt-test-" + util::randomHex(8));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void writeFile(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write test file");
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string readFile(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string bytesOfSize(size_t size, uint32_t seed) {
    std::string out;
    out.resize(size);
    uint32_t x = seed ? seed : 1;
    for (size_t i = 0; i < size; ++i) {
        x = x * 1664525u + 1013904223u;
        out[i] = static_cast<char>(x >> 24);
    }
    return out;
}

void makeFixture(const fs::path& root, bool with_symlink = false) {
    fs::create_directories(root / "a" / "b" / "c" / "d");
    fs::create_directories(root / "emptydir");
    writeFile(root / "a" / "filea.txt", "hello file a\n");
    writeFile(root / "a" / "b" / "fileb.txt", "hello file b\n");
    writeFile(root / "a" / "b" / "c" / "filec.bin", bytesOfSize(1000, 1));
    writeFile(root / "a" / "b" / "c" / "ubuntu.iso", bytesOfSize(150000, 2));
    writeFile(root / "a" / "b" / "c" / "d" / "-dash.txt", "dash\n");
    writeFile(root / "a" / "b" / "c" / "d" / "@at.txt", "at\n");
    writeFile(root / "a" / "b" / "c" / "d" / "small1.txt", "small1\n");
    writeFile(root / "a" / "b" / "c" / "d" / "mid1.bin", bytesOfSize(30000, 3));
    writeFile(root / "a" / "b" / "c" / "d" / "mid2.bin", bytesOfSize(30000, 4));
    writeFile(root / "a" / "b" / "c" / "d" / "empty.txt", "");
    if (with_symlink) {
        std::error_code ec;
        fs::create_symlink(root / "a" / "filea.txt", root / "a" / "link.txt", ec);
    }
}

EncryptOptions smallOptions() {
    EncryptOptions options;
    options.solo_threshold = 64 * 1024;
    options.group_limit = 40 * 1024;
    options.part_max_bytes = 100 * 1024;
    options.sidecar_max_bytes = 100 * 1024;
    options.verify_archives = true;
    return options;
}

std::map<std::string, std::pair<uint64_t, size_t>> groupsFromVault(const Vault& vault) {
    std::map<std::string, std::pair<uint64_t, size_t>> groups;
    for (const auto& file : vault.listFiles()) {
        auto& value = groups[file.archive_rel_path];
        value.first += file.size;
        value.second += 1;
    }
    return groups;
}

void testCrypto() {
    crypto::ensureSodium();
    const auto key = crypto::randomKey();
    const std::string plain = "treecrypt test plaintext";
    const std::string ad = "treecrypt/test/v1";
    const auto blob = crypto::seal(key, plain, ad);
    std::string opened;
    CHECK(crypto::open(key, blob, ad, &opened));
    CHECK(opened == plain);
    std::string wrong;
    CHECK(!crypto::open(key, blob, "wrong-ad", &wrong));
    auto tampered = blob;
    tampered.back() ^= 1;
    CHECK(!crypto::open(key, tampered, ad, &wrong));

    KdfParams params;
    params.ops = 1;
    params.mem_bytes = 8 * 1024 * 1024;
    for (size_t i = 0; i < params.salt.size(); ++i) params.salt[i] = static_cast<uint8_t>(i + 1);
    const auto derived = crypto::deriveKey("correct horse battery staple", params);
    const auto derived2 = crypto::deriveKey("correct horse battery staple", params);
    CHECK(derived == derived2);
    const auto other = crypto::deriveKey("wrong", params);
    CHECK(derived != other);

    const auto index_key = crypto::derivePathIndexKey(key);
    const auto a = crypto::pathIndex(index_key, "a/b/c.txt");
    const auto b = crypto::pathIndex(index_key, "a/b/c.txt");
    CHECK(a == b);
    const auto c = crypto::pathIndex(index_key, "a/b/d.txt");
    CHECK(a != c);
    CHECK(crypto::foldedPathIndex(index_key, "A/B/C.TXT") == crypto::foldedPathIndex(index_key, "a/b/c.txt"));
}

void testKeyFiles() {
    TempDir temp;
    const auto key = MasterKey::generate();
    const fs::path path = temp.path / "sub" / "tree.key";
    std::string error;
    CHECK(saveKeyFile(path, key, &error));
    auto loaded = loadKeyFile(path, &error);
    CHECK(loaded.has_value());
#ifndef _WIN32
    fs::permissions(path, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    auto relaxed = loadKeyFile(path, &error);
    CHECK(!relaxed.has_value());
#endif
}

void testCopyRoundTrip() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    const fs::path encrypted = temp.path / "encrypted";
    makeFixture(source);

    auto key = MasterKey::generate();
    std::string error;
    const fs::path db = conventionalDatabasePath(encrypted);
    auto vault = Vault::createWithKey(db, key, &error);
    CHECK(vault != nullptr);
    if (!vault) {
        std::cerr << error << "\n";
        return;
    }

    auto options = smallOptions();
    int part_callbacks = 0;
    std::vector<PartInfo> parts;
    auto result = encryptTree(
        *vault, source, encrypted, options,
        [](const Progress&) { return true; },
        [&](const PartInfo& part) {
            ++part_callbacks;
            parts.push_back(part);
        },
        &error);
    CHECK(result.ok);
    if (!result.ok) std::cerr << "encrypt: " << result.error << "\n";
    CHECK(result.files == 10);
    CHECK(result.archives >= 3);
    CHECK(part_callbacks >= 1);
    CHECK(vault->fileCount() == 10);
    CHECK(vault->archiveCount() == result.archives);
    CHECK(vault->encryptedBytes() > 0);

    // Every source file is represented exactly once.
    const auto files = vault->listFiles();
    CHECK(files.size() == 10);
    std::set<std::string> rels;
    for (const auto& file : files) rels.insert(file.rel_path);
    for (const char* expected : {
             "a/filea.txt", "a/b/fileb.txt", "a/b/c/filec.bin", "a/b/c/ubuntu.iso",
             "a/b/c/d/-dash.txt", "a/b/c/d/@at.txt", "a/b/c/d/small1.txt",
             "a/b/c/d/mid1.bin", "a/b/c/d/mid2.bin", "a/b/c/d/empty.txt"}) {
        CHECK(rels.count(expected) == 1);
    }

    // Grouping is per directory and respects the source-byte limit.
    const auto groups = groupsFromVault(*vault);
    for (const auto& [archive, info] : groups) {
        CHECK(info.first <= options.group_limit || info.second == 1);
        (void)archive;
    }
    // Solo files have private archives.
    for (const auto& file : files) {
        if (file.size >= options.solo_threshold) {
            const auto& group = groups.at(file.archive_rel_path);
            CHECK(group.second == 1);
            CHECK(group.first == file.size);
        }
    }
    // Sidecars exist for archives under the threshold.
    for (const auto& archive : vault->listArchives()) {
        if (archive.archive_size <= options.sidecar_max_bytes) {
            CHECK(archive.has_sidecar);
            CHECK(archive.sidecar_size == archive.archive_size);
        }
    }
    CHECK(result.sidecars >= 1);

    // Encrypted names are gibberish and no original filename appears in the
    // archive bytes or database bytes (headers are encrypted).
    const std::regex gibberish("^[a-z0-9]{28}$");
    const std::regex archive_name("^[a-z0-9]{28}\\.7z$");
    std::set<std::string> encrypted_components;
    for (const auto& dir : vault->listDirs()) {
        if (dir.encrypted_rel_path.empty()) continue;
        for (const auto& component : fs::path(dir.encrypted_rel_path)) {
            CHECK(std::regex_match(component.string(), gibberish));
            encrypted_components.insert(component.string());
        }
    }
    for (const char* original_dir : {"a", "b", "c", "d", "emptydir"}) {
        CHECK(encrypted_components.count(original_dir) == 0);
    }
    for (const auto& archive : vault->listArchives()) {
        const std::string name = fs::path(archive.encrypted_rel_path).filename().string();
        CHECK(std::regex_match(name, archive_name));
    }
    const std::array<const char*, 6> forbidden = {
        "filea.txt", "fileb.txt", "ubuntu.iso", "mid1.bin", "small1.txt", "emptydir"};
    for (const auto& entry : fs::recursive_directory_iterator(encrypted)) {
        if (!entry.is_regular_file()) continue;
        const auto data = readFile(entry.path());
        for (const char* needle : forbidden) {
            CHECK(data.find(needle) == std::string::npos);
        }
    }
#ifndef _WIN32
    struct stat st {};
    CHECK(::stat(db.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
#endif

    // Lookup and selective decrypt.
    auto found = vault->findFile("a/b/c/d/mid1.bin");
    CHECK(found.has_value());
    CHECK(found && found->size == 30000);
    CHECK(!vault->findFile("does/not/exist").has_value());
    CHECK(vault->searchFiles("mid1", 10).size() == 1);
    const fs::path selected_out = temp.path / "selected";
    auto selected = decryptPaths(*vault, {"a/b/c/d/mid1.bin"}, selected_out);
    CHECK(selected.ok);
    CHECK(selected.files == 1);
    CHECK(readFile(selected_out / "a/b/c/d/mid1.bin") == bytesOfSize(30000, 3));

    // Full decrypt and byte comparison.
    const fs::path restored = temp.path / "restored";
    auto decrypted = decryptAll(*vault, restored);
    CHECK(decrypted.ok);
    CHECK(decrypted.files == 10);
    for (const auto& file : files) {
        CHECK(readFile(restored / util::relFromUtf8(file.rel_path)) ==
              readFile(source / util::relFromUtf8(file.rel_path)));
    }
    CHECK(fs::is_directory(restored / "emptydir"));

    // Verify all archives and sidecars.
    auto verified = verifyAll(*vault);
    CHECK(verified.ok);
    CHECK(verified.failed == 0);

    // Wrong master key does not unlock.
    auto reopened = Vault::open(db, &error);
    CHECK(reopened != nullptr);
    if (reopened) {
        auto wrong_key = MasterKey::generate();
        CHECK(!reopened->unlockWithKey(wrong_key, &error));
        CHECK(reopened->unlockWithKey(key, &error));
        auto reopened_files = reopened->listFiles();
        CHECK(reopened_files.size() == 10);
    }

    // Tamper with a primary archive; decryption must fall back to a sidecar.
    auto selected_file = vault->findFile("a/filea.txt");
    CHECK(selected_file.has_value() && selected_file->has_sidecar);
    if (selected_file && selected_file->has_sidecar) {
        const fs::path primary = encrypted / util::relFromUtf8(selected_file->archive_rel_path);
        {
            std::fstream out(primary, std::ios::in | std::ios::out | std::ios::binary);
            out.seekp(0, std::ios::beg);
            const char junk[] = "TAMPERED";
            out.write(junk, sizeof(junk) - 1);
        }
        const fs::path fallback_out = temp.path / "fallback";
        auto fallback = decryptPaths(*vault, {"a/filea.txt"}, fallback_out);
        CHECK(fallback.ok);
        CHECK(fallback.warnings.size() == 1);
        CHECK(readFile(fallback_out / "a" / "filea.txt") == "hello file a\n");
    }
}

void testIncremental() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    const fs::path encrypted = temp.path / "encrypted";
    makeFixture(source);
    auto key = MasterKey::generate();
    std::string error;
    auto vault = Vault::createWithKey(conventionalDatabasePath(encrypted), key, &error);
    CHECK(vault != nullptr);
    if (!vault) return;
    auto options = smallOptions();
    options.sidecar_max_bytes = 0;
    auto first = encryptTree(*vault, source, encrypted, options, {}, {}, &error);
    CHECK(first.ok);
    const auto initial_archives = vault->archiveCount();

    writeFile(source / "a" / "new.txt", "new content\n");
    writeFile(source / "a" / "b" / "fileb.txt", "changed content\n");
    options.incremental = true;
    auto second = encryptTree(*vault, source, encrypted, options, {}, {}, &error);
    CHECK(second.ok);
    CHECK(second.files == 2);
    CHECK(vault->archiveCount() > initial_archives);
    CHECK(vault->fileCount() == 11);
    auto changed = vault->findFile("a/b/fileb.txt");
    CHECK(changed.has_value());
    const fs::path restored = temp.path / "restored";
    auto decrypted = decryptAll(*vault, restored);
    CHECK(decrypted.ok);
    for (const auto& entry : fs::recursive_directory_iterator(source)) {
        if (!entry.is_regular_file()) continue;
        const auto rel = entry.path().lexically_relative(source);
        CHECK(readFile(restored / rel) == readFile(entry.path()));
    }
}

void testInPlace() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    const fs::path original = temp.path / "original";
    makeFixture(source);
    std::error_code ec;
    fs::copy(source, original, fs::copy_options::recursive, ec);
    CHECK(!ec);

    auto key = MasterKey::generate();
    std::string error;
    auto vault = Vault::createWithKey(conventionalDatabasePath(source), key, &error);
    CHECK(vault != nullptr);
    if (!vault) return;
    EncryptOptions options = smallOptions();
    options.mode = EncryptMode::InPlace;
    options.sidecar_max_bytes = 0;
    auto result = encryptTree(*vault, source, source, options, {}, {}, &error);
    CHECK(result.ok);
    if (!result.ok) std::cerr << result.error << "\n";
    CHECK(!fs::exists(source / "a" / "filea.txt"));
    CHECK(!fs::exists(source / "a"));
    CHECK(fs::exists(source / ".treecrypt" / "treecrypt.db"));
    const fs::path restored = temp.path / "restored";
    auto decrypted = decryptAll(*vault, restored);
    CHECK(decrypted.ok);
    for (const auto& entry : fs::recursive_directory_iterator(original)) {
        if (!entry.is_regular_file()) continue;
        const auto rel = entry.path().lexically_relative(original);
        CHECK(readFile(restored / rel) == readFile(entry.path()));
    }
    CHECK(fs::is_directory(restored / "emptydir"));
}

void testInPlaceSymlinkRefused() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    makeFixture(source, true);
    auto key = MasterKey::generate();
    std::string error;
    auto vault = Vault::createWithKey(conventionalDatabasePath(source), key, &error);
    CHECK(vault != nullptr);
    if (!vault) return;
    EncryptOptions options = smallOptions();
    options.mode = EncryptMode::InPlace;
    options.sidecar_max_bytes = 0;
    auto result = encryptTree(*vault, source, source, options, {}, {}, &error);
    CHECK(!result.ok);
    CHECK(fs::exists(source / "a" / "filea.txt"));
    CHECK(fs::exists(source / "a" / "link.txt"));
}

void testPassphrase() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    const fs::path encrypted = temp.path / "encrypted";
    makeFixture(source);
    KdfParams params;
    params.ops = 1;
    params.mem_bytes = 8 * 1024 * 1024;
    std::string error;
    auto vault = Vault::createWithPassphrase(
        conventionalDatabasePath(encrypted), "correct horse battery staple", params, &error);
    CHECK(vault != nullptr);
    if (!vault) return;
    auto options = smallOptions();
    options.sidecar_max_bytes = 0;
    auto result = encryptTree(*vault, source, encrypted, options, {}, {}, &error);
    CHECK(result.ok);
    auto reopened = Vault::open(conventionalDatabasePath(encrypted), &error);
    CHECK(reopened != nullptr);
    if (reopened) {
        CHECK(!reopened->unlock("wrong", &error));
        CHECK(reopened->unlock("correct horse battery staple", &error));
        CHECK(reopened->fileCount() == 10);
    }
}

void testEmptyFileAndDirRoundTrip() {
    TempDir temp;
    const fs::path source = temp.path / "src";
    fs::create_directories(source / "empty" / "deeper");
    writeFile(source / "zero.bin", "");
    auto key = MasterKey::generate();
    std::string error;
    auto vault = Vault::createWithKey(conventionalDatabasePath(temp.path / "enc"), key, &error);
    CHECK(vault != nullptr);
    if (!vault) return;
    EncryptOptions options;
    options.sidecar_max_bytes = 0;
    options.part_max_bytes = 0;
    auto result = encryptTree(*vault, source, temp.path / "enc", options, {}, {}, &error);
    CHECK(result.ok);
    const fs::path restored = temp.path / "restored";
    auto decrypted = decryptAll(*vault, restored);
    CHECK(decrypted.ok);
    CHECK(fs::is_directory(restored / "empty" / "deeper"));
    CHECK(fs::is_regular_file(restored / "zero.bin"));
    CHECK(readFile(restored / "zero.bin").empty());
}

} // namespace

int main() {
    try {
        if (sodium_init() < 0) throw std::runtime_error("libsodium init failed");
        testCrypto();
        testKeyFiles();
        testCopyRoundTrip();
        testIncremental();
        testInPlace();
        testInPlaceSymlinkRefused();
        testPassphrase();
        testEmptyFileAndDirRoundTrip();
    } catch (const std::exception& ex) {
        std::cerr << "fatal: " << ex.what() << "\n";
        return 1;
    }
    std::cout << g_checks << " checks, " << g_failures << " failures\n";
    return g_failures == 0 ? 0 : 1;
}
