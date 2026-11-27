#include "crypto.h"

#include <sodium.h>

#include <cstring>
#include <mutex>
#include <stdexcept>

#include "util.h"

namespace treecrypt::crypto {

namespace {
std::once_flag g_sodium_once;
std::array<uint8_t, kKeyBytes> keyedBlake2b(
    const std::array<uint8_t, kKeyBytes>& key,
    const void* data,
    size_t size) {
    std::array<uint8_t, kKeyBytes> out{};
    if (crypto_generichash(
            out.data(), out.size(), static_cast<const unsigned char*>(data), size, key.data(),
            key.size()) != 0) {
        util::throwError("BLAKE2b failure");
    }
    return out;
}
} // namespace

void ensureSodium() {
    std::call_once(g_sodium_once, []() {
        if (sodium_init() < 0) throw std::runtime_error("libsodium initialization failed");
    });
}

KdfParams defaultKdfParams() {
    KdfParams params;
    params.ops = crypto_pwhash_OPSLIMIT_MODERATE;
    params.mem_bytes = crypto_pwhash_MEMLIMIT_MODERATE;
    const auto salt = util::randomBytes(kSaltBytes);
    std::memcpy(params.salt.data(), salt.data(), params.salt.size());
    return params;
}

std::array<uint8_t, kKeyBytes> randomKey() {
    ensureSodium();
    std::array<uint8_t, kKeyBytes> key{};
    randombytes_buf(key.data(), key.size());
    return key;
}

std::array<uint8_t, kKeyBytes> deriveKey(
    const std::string& passphrase,
    const KdfParams& params) {
    ensureSodium();
    if (params.ops < crypto_pwhash_OPSLIMIT_MIN || params.mem_bytes < crypto_pwhash_MEMLIMIT_MIN) {
        util::throwError("Argon2id parameters are below the libsodium minimum");
    }
    if (params.mem_bytes > crypto_pwhash_MEMLIMIT_MAX ||
        params.ops > static_cast<uint64_t>(crypto_pwhash_OPSLIMIT_MAX)) {
        util::throwError("Argon2id parameters are too large");
    }
    std::array<uint8_t, kKeyBytes> key{};
    if (crypto_pwhash(
            key.data(), key.size(), passphrase.data(), passphrase.size(), params.salt.data(),
            params.ops, static_cast<size_t>(params.mem_bytes), crypto_pwhash_ALG_ARGON2ID13) != 0) {
        util::throwError("Argon2id key derivation failed (out of memory?)");
    }
    return key;
}

std::string generateArchivePassword() {
    ensureSodium();
    // 48 alphanumeric bytes = ~248 bits. No shell metacharacters are present,
    // and 7-Zip accepts this length.
    return util::randomAlnum(48);
}

std::vector<uint8_t> seal(
    const std::array<uint8_t, kKeyBytes>& key,
    const void* plaintext,
    size_t size,
    std::string_view associated_data) {
    ensureSodium();
    std::vector<uint8_t> out(kNonceBytes + size + kTagBytes);
    randombytes_buf(out.data(), kNonceBytes);
    unsigned long long out_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.data() + kNonceBytes, &out_len,
            static_cast<const unsigned char*>(plaintext), size,
            reinterpret_cast<const unsigned char*>(associated_data.data()), associated_data.size(),
            nullptr, out.data(), key.data()) != 0) {
        util::throwError("AEAD encryption failed");
    }
    out.resize(kNonceBytes + static_cast<size_t>(out_len));
    return out;
}

std::vector<uint8_t> seal(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::string& plaintext,
    std::string_view associated_data) {
    return seal(key, plaintext.data(), plaintext.size(), associated_data);
}

bool open(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::vector<uint8_t>& blob,
    std::string_view associated_data,
    std::vector<uint8_t>* plaintext) {
    ensureSodium();
    if (blob.size() < kNonceBytes + kTagBytes) return false;
    std::vector<uint8_t> out(blob.size() - kNonceBytes - kTagBytes);
    unsigned long long out_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.data(), &out_len, nullptr, blob.data() + kNonceBytes,
            blob.size() - kNonceBytes,
            reinterpret_cast<const unsigned char*>(associated_data.data()), associated_data.size(),
            blob.data(), key.data()) != 0) {
        sodium_memzero(out.data(), out.size());
        return false;
    }
    out.resize(static_cast<size_t>(out_len));
    if (plaintext) *plaintext = std::move(out);
    ++out_len; // silence unused warnings on some toolchains
    return true;
}

bool open(
    const std::array<uint8_t, kKeyBytes>& key,
    const std::vector<uint8_t>& blob,
    std::string_view associated_data,
    std::string* plaintext) {
    std::vector<uint8_t> out;
    if (!open(key, blob, associated_data, &out)) return false;
    if (plaintext) plaintext->assign(out.begin(), out.end());
    sodium_memzero(out.data(), out.size());
    return true;
}

std::array<uint8_t, kKeyBytes> derivePathIndexKey(
    const std::array<uint8_t, kKeyBytes>& master) {
    static constexpr char domain[] = "treecrypt/path-index/v1";
    return keyedBlake2b(master, domain, sizeof(domain) - 1);
}

std::array<uint8_t, kKeyBytes> pathIndex(
    const std::array<uint8_t, kKeyBytes>& path_key,
    const std::string& normalized_rel_path) {
    return keyedBlake2b(path_key, normalized_rel_path.data(), normalized_rel_path.size());
}

std::array<uint8_t, kKeyBytes> foldedPathIndex(
    const std::array<uint8_t, kKeyBytes>& path_key,
    const std::string& normalized_rel_path) {
    const std::string folded = util::lowerAscii(normalized_rel_path);
    return pathIndex(path_key, folded);
}

std::string passwordAssociatedData(const std::string& encrypted_name) {
    return "treecrypt/archive-password/v1:" + encrypted_name;
}

std::string dirNameAssociatedData(int64_t parent_id) {
    return "treecrypt/dir-name/v1:" + std::to_string(parent_id);
}

std::string fileNameAssociatedData(int64_t dir_id) {
    return "treecrypt/file-name/v1:" + std::to_string(dir_id);
}

} // namespace treecrypt::crypto
