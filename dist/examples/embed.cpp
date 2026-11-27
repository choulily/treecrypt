// Minimal embedding example for the TreeCrypt core library.
//
//   treecrypt-embed-demo <key-file> <source-dir> <encrypted-dir> [restored-dir]
//
// It creates a fresh vault (or reuses one), encrypts the source tree, lists the
// decrypted index, and decrypts everything. This demonstrates the intended
// integration surface: link TreeCrypt::core and drive Vault/encryptTree/
// decryptAll. The library owns the SQLite database and key wrapping.
#include <filesystem>
#include <iostream>
#include <string>

#include "treecrypt/treecrypt.h"

int main(int argc, char** argv) {
    if (argc < 4 || argc > 5) {
        std::cerr << "usage: " << argv[0]
                  << " <key-file> <source-dir> <encrypted-dir> [restored-dir]\n";
        return 2;
    }
    namespace fs = std::filesystem;
    const fs::path key_path = treecrypt::pathFromUtf8(argv[1]);
    const fs::path source = treecrypt::pathFromUtf8(argv[2]);
    const fs::path encrypted = treecrypt::pathFromUtf8(argv[3]);
    const fs::path restored = argc == 5
                                  ? treecrypt::pathFromUtf8(argv[4])
                                  : fs::path(encrypted.string() + ".restored");

    std::string error;
    std::optional<treecrypt::MasterKey> key;
    if (fs::exists(key_path)) {
        key = treecrypt::loadKeyFile(key_path, &error);
    } else {
        key = treecrypt::MasterKey::generate();
        if (key && !treecrypt::saveKeyFile(key_path, *key, &error)) key.reset();
    }
    if (!key) {
        std::cerr << "key error: " << error << "\n";
        return 1;
    }

    const fs::path db_path = treecrypt::conventionalDatabasePath(encrypted);
    std::unique_ptr<treecrypt::Vault> vault;
    if (fs::exists(db_path)) {
        vault = treecrypt::Vault::open(db_path, &error);
        if (vault && !vault->unlockWithKey(*key, &error)) vault.reset();
    } else {
        vault = treecrypt::Vault::createWithKey(db_path, *key, &error);
    }
    if (!vault) {
        std::cerr << "vault error: " << error << "\n";
        return 1;
    }

    treecrypt::EncryptOptions encrypt_options;
    encrypt_options.part_max_bytes = 64ull * 1024ull * 1024ull;
    encrypt_options.sidecar_max_bytes = 0;
    encrypt_options.verify_archives = true;
    if (fs::exists(db_path) && vault->fileCount() > 0) encrypt_options.incremental = true;

    auto encrypted_result = treecrypt::encryptTree(
        *vault, source, encrypted, encrypt_options,
        [](const treecrypt::Progress& progress) {
            if (progress.files_total && progress.files_done == progress.files_total) {
                std::cout << "encrypted " << progress.files_done << " files\n";
            }
            return true;
        },
        {}, &error);
    if (!encrypted_result.ok) {
        std::cerr << "encrypt error: " << error << "\n";
        return 1;
    }

    std::cout << "vault has " << vault->fileCount() << " files in "
              << vault->archiveCount() << " archives\n";
    for (const auto& file : vault->listFiles()) {
        std::cout << "  " << file.rel_path << "  " << treecrypt::formatBytes(file.size)
                  << "  part " << file.part << "\n";
    }

    treecrypt::DecryptOptions decrypt_options;
    auto decrypted_result = treecrypt::decryptAll(
        *vault, restored, decrypt_options,
        [](const treecrypt::Progress& progress) {
            (void)progress;
            return true;
        },
        &error);
    if (!decrypted_result.ok) {
        std::cerr << "decrypt error: " << error << "\n";
        return 1;
    }
    std::cout << "decrypted " << decrypted_result.files << " files to "
              << treecrypt::pathToUtf8(restored) << "\n";
    return 0;
}
