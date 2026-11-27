#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "treecrypt/treecrypt.h"

namespace treecrypt::crypto {

constexpr size_t kKeyBytes = 32;
constexpr size_t kNonceBytes = 24;
constexpr size_t kTagBytes = 16;
constexpr size_t kSaltBytes = 16;

void ensureSodium();
KdfParams defaultKdfParams();
std::array<uint8_t, kKeyBytes> randomKey();
std::array<uint8_t, kKeyBytes> deriveKey(const std::string& passphrase, const KdfParams& params);
std::string generateArchivePassword();

// Returned blob = 24-byte nonce || AEAD ciphertext (which includes the tag).
std::vector<uint8_t> seal(
    const std::array<uint8_t, kKeyBytes>& key,
    const void* plaintext,
    size_t size,
    std::string_view associated_data);
std::vector<uint8_t> seal(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::string& plaintext,
    std::string_view associated_data);
bool open(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::vector<uint8_t>& blob,
    std::string_view associated_data,
    std::string* plaintext);
bool open(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::vector<uint8_t>& blob,
    std::string_view associated_data,
    std::vector<uint8_t>* plaintext);

std::array<uint8_t, kKeyBytes> derivePathIndexKey(
    const std::array<uint8_t, kKeyBytes>& master);
std::array<uint8_t, kKeyBytes> pathIndex(
    const std::array<uint8_t, kKeyBytes>& path_key,
    const std::string& normalized_rel_path);
std::array<uint8_t, kKeyBytes> foldedPathIndex(
    const std::array<uint8_t, kKeyBytes>& path_key,
    const std::string& normalized_rel_path);

std::string passwordAssociatedData(const std::string& encrypted_name);
std::string dirNameAssociatedData(int64_t parent_id);
std::string fileNameAssociatedData(int64_t dir_id);

} // namespace treecrypt::crypto
