#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace treecrypt::util {

namespace fs = std::filesystem;

std::string pathToUtf8(const fs::path& path);
fs::path pathFromUtf8(const std::string& text);
std::string relToUtf8(const fs::path& relative_path); // '/' separated
fs::path relFromUtf8(const std::string& relative_path);

std::string randomAlnum(size_t length);
std::vector<uint8_t> randomBytes(size_t length);
std::string randomHex(size_t bytes);
std::string toHex(const uint8_t* data, size_t size);
std::string toHex(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromHex(const std::string& text, bool* ok = nullptr);

int64_t nowNs();
std::string nowIso8601();
std::string formatBytes(uint64_t bytes);
std::string lowerAscii(std::string text);
std::string jsonEscape(std::string_view text);

std::array<uint8_t, 32> sha256Buffer(const void* data, size_t size);
std::array<uint8_t, 32> sha256File(const fs::path& path);
std::array<uint8_t, 32> sha256File(const fs::path& path, uint64_t* size_out);

struct FileMeta {
    uint64_t size = 0;
    int64_t mtime_ns = 0;
    uint32_t mode = 0;
    bool regular = false;
    bool symlink = false;
    bool directory = false;
};

std::optional<FileMeta> statPath(const fs::path& path, std::string* error = nullptr);
void setFileMtimeNs(const fs::path& path, int64_t mtime_ns);
void setPathMode(const fs::path& path, uint32_t mode);

void ensureDirectory(const fs::path& path, bool private_dir = false);
void ensureParentDirectory(const fs::path& path, bool private_dir = false);
void atomicWriteFile(const fs::path& path, const void* data, size_t size, uint32_t mode = 0600);
void atomicWriteFile(const fs::path& path, const std::string& data, uint32_t mode = 0600);
void fsyncFile(const fs::path& path);
void fsyncDirectory(const fs::path& path);
void copyFileDurable(const fs::path& from, const fs::path& to);
void secureEraseFile(const fs::path& path);

bool isSafeComponent(const std::string& component);
void validateRelativePath(const std::string& rel_path);
std::string normalizeRelInput(std::string path);
fs::path safeJoin(const fs::path& root, const std::string& rel_path);
void requireSafeOutputPath(const fs::path& output_root, const fs::path& candidate);

[[noreturn]] void throwError(const std::string& message);

// Environment / paths
fs::path userConfigDirectory(); // ~/.config or %APPDATA%
bool pathIsWithin(const fs::path& child, const fs::path& parent);
fs::path weaklyCanonical(const fs::path& path);

} // namespace treecrypt::util
