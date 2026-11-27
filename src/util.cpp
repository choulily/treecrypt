#include "util.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#  define NOMINMAX
#  include <windows.h>
#  include <io.h>
#  include <sys/stat.h>
#  include <sys/utime.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#  include <utime.h>
#endif

namespace treecrypt::util {

namespace {
constexpr char kAlphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
}

std::string pathToUtf8(const fs::path& path) {
#ifdef _WIN32
    auto u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
#else
    return path.string();
#endif
}

fs::path pathFromUtf8(const std::string& text) {
#ifdef _WIN32
    std::u8string u8(text.begin(), text.end());
    return fs::path(u8);
#else
    return fs::path(text);
#endif
}

std::string relToUtf8(const fs::path& relative_path) {
    std::string out;
    for (const auto& part : relative_path) {
        std::string piece = pathToUtf8(part);
        if (piece.empty() || piece == ".") continue;
        if (!out.empty()) out.push_back('/');
        out += piece;
    }
    return out;
}

fs::path relFromUtf8(const std::string& relative_path) {
    fs::path out;
    size_t start = 0;
    while (start <= relative_path.size()) {
        size_t slash = relative_path.find('/', start);
        const std::string piece = relative_path.substr(
            start, slash == std::string::npos ? std::string::npos : slash - start);
        if (!piece.empty()) out /= pathFromUtf8(piece);
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return out;
}

std::vector<uint8_t> randomBytes(size_t length) {
    std::vector<uint8_t> out(length);
    if (length) randombytes_buf(out.data(), out.size());
    return out;
}

std::string randomAlnum(size_t length) {
    std::string out;
    out.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        out.push_back(kAlphabet[randombytes_uniform(sizeof(kAlphabet) - 1)]);
    }
    return out;
}

std::string toHex(const uint8_t* data, size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.resize(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0f];
    }
    return out;
}

std::string toHex(const std::vector<uint8_t>& data) { return toHex(data.data(), data.size()); }

std::string randomHex(size_t bytes) {
    const auto data = randomBytes(bytes);
    return toHex(data);
}

std::vector<uint8_t> fromHex(const std::string& text, bool* ok) {
    auto fail = [&]() {
        if (ok) *ok = false;
        return std::vector<uint8_t>{};
    };
    if (text.size() % 2 != 0) return fail();
    std::vector<uint8_t> out(text.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = nibble(text[i * 2]);
        int lo = nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return fail();
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    if (ok) *ok = true;
    return out;
}

int64_t nowNs() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string nowIso8601() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream ss;
    ss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return ss.str();
}

std::string formatBytes(uint64_t bytes) {
    static constexpr const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < std::size(units)) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream ss;
    if (unit == 0) {
        ss << bytes << ' ' << units[unit];
    } else {
        ss << std::fixed << std::setprecision(1) << value << ' ' << units[unit];
    }
    return ss.str();
}

std::string lowerAscii(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return text;
}

std::string jsonEscape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::array<uint8_t, 32> sha256Buffer(const void* data, size_t size) {
    std::array<uint8_t, 32> out{};
    crypto_hash_sha256(out.data(), static_cast<const unsigned char*>(data), size);
    return out;
}

std::array<uint8_t, 32> sha256File(const fs::path& path) {
    uint64_t ignored = 0;
    return sha256File(path, &ignored);
}

std::array<uint8_t, 32> sha256File(const fs::path& path, uint64_t* size_out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throwError("cannot open file for hashing: " + pathToUtf8(path));
    crypto_hash_sha256_state state;
    crypto_hash_sha256_init(&state);
    std::vector<char> buffer(1024 * 1024);
    uint64_t total = 0;
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            crypto_hash_sha256_update(
                &state, reinterpret_cast<const unsigned char*>(buffer.data()),
                static_cast<unsigned long long>(got));
            total += static_cast<uint64_t>(got);
        }
    }
    if (in.bad()) throwError("read failure while hashing: " + pathToUtf8(path));
    std::array<uint8_t, 32> out{};
    crypto_hash_sha256_final(&state, out.data());
    std::fill(buffer.begin(), buffer.end(), 0);
    if (size_out) *size_out = total;
    return out;
}

std::optional<FileMeta> statPath(const fs::path& path, std::string* error) {
    FileMeta meta;
    std::error_code ec;
    const fs::file_status sym_status = fs::symlink_status(path, ec);
    if (ec) {
        if (error) *error = "cannot stat " + pathToUtf8(path) + ": " + ec.message();
        return std::nullopt;
    }
    meta.symlink = fs::is_symlink(sym_status);
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        if (error) *error = "cannot stat " + pathToUtf8(path);
        return std::nullopt;
    }
    meta.directory = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    meta.symlink = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    meta.regular = !meta.directory && !meta.symlink;
    const ULARGE_INTEGER sz{{data.nFileSizeLow, data.nFileSizeHigh}};
    meta.size = sz.QuadPart;
    const ULARGE_INTEGER ft{{data.ftLastWriteTime.dwLowDateTime, data.ftLastWriteTime.dwHighDateTime}};
    constexpr uint64_t epoch_diff = 11644473600ull;
    const uint64_t hundred_ns = ft.QuadPart;
    if (hundred_ns >= epoch_diff * 10000000ull) {
        meta.mtime_ns = static_cast<int64_t>((hundred_ns - epoch_diff * 10000000ull) * 100ull);
    }
    meta.mode = meta.regular ? 0644 : 0755;
#else
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) {
        if (error) *error = "cannot stat " + pathToUtf8(path) + ": " + std::strerror(errno);
        return std::nullopt;
    }
    meta.symlink = S_ISLNK(st.st_mode);
    if (meta.symlink && ::stat(path.c_str(), &st) != 0) {
        meta.regular = false;
        meta.directory = false;
        meta.size = 0;
        meta.mode = static_cast<uint32_t>(st.st_mode & 07777);
        meta.mtime_ns = 0;
        return meta;
    }
    meta.directory = S_ISDIR(st.st_mode);
    meta.regular = S_ISREG(st.st_mode);
    meta.size = meta.regular ? static_cast<uint64_t>(st.st_size) : 0;
    meta.mode = static_cast<uint32_t>(st.st_mode & 07777);
    meta.mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000ll + st.st_mtim.tv_nsec;
#endif
    return meta;
}

void setFileMtimeNs(const fs::path& path, int64_t mtime_ns) {
#ifdef _WIN32
    if (mtime_ns <= 0) return;
    const uint64_t hundred_ns = static_cast<uint64_t>(mtime_ns / 100) + 11644473600ull * 10000000ull;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(hundred_ns & 0xffffffffull);
    ft.dwHighDateTime = static_cast<DWORD>(hundred_ns >> 32);
    HANDLE h = CreateFileW(
        path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        SetFileTime(h, nullptr, nullptr, &ft);
        CloseHandle(h);
    }
#else
    if (mtime_ns <= 0) return;
    struct timespec times[2]{};
    times[0].tv_nsec = UTIME_OMIT;
    times[1].tv_sec = static_cast<time_t>(mtime_ns / 1000000000ll);
    times[1].tv_nsec = static_cast<long>(mtime_ns % 1000000000ll);
    ::utimensat(AT_FDCWD, path.c_str(), times, AT_SYMLINK_NOFOLLOW);
#endif
}

void setPathMode(const fs::path& path, uint32_t mode) {
#ifdef _WIN32
    (void)path;
    (void)mode;
#else
    if (mode != 0) ::chmod(path.c_str(), static_cast<mode_t>(mode & 07777));
#endif
}

void ensureDirectory(const fs::path& path, bool private_dir) {
    if (path.empty()) return;
    std::error_code ec;
    fs::create_directories(path, ec);
    if (ec && !fs::is_directory(path)) {
        throwError("cannot create directory " + pathToUtf8(path) + ": " + ec.message());
    }
#ifndef _WIN32
    ::chmod(path.c_str(), private_dir ? 0700 : 0755);
#else
    (void)private_dir;
#endif
}

void ensureParentDirectory(const fs::path& path, bool private_dir) {
    ensureDirectory(path.parent_path(), private_dir);
}

void atomicWriteFile(const fs::path& path, const void* data, size_t size, uint32_t mode) {
    ensureParentDirectory(path, mode == 0600);
    fs::path temp = path;
    temp += ".tmp-" + randomHex(6);
#ifdef _WIN32
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) throwError("cannot create temporary file " + pathToUtf8(temp));
        out.write(static_cast<const char*>(data), static_cast<std::streamsize>(size));
        out.flush();
        if (!out) {
            std::error_code ignored;
            fs::remove(temp, ignored);
            throwError("cannot write temporary file " + pathToUtf8(temp));
        }
    }
    fsyncFile(temp);
    std::error_code ec;
    fs::rename(temp, path, ec);
    if (ec) {
        fs::remove(temp, ec);
        throwError("cannot install file " + pathToUtf8(path));
    }
#else
    int fd = ::open(
        temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, static_cast<mode_t>(mode));
    if (fd < 0) throwError("cannot create temporary file " + pathToUtf8(temp));
    size_t written = 0;
    const char* bytes = static_cast<const char*>(data);
    while (written < size) {
        ssize_t n = ::write(fd, bytes + written, size - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(temp.c_str());
            throwError("write failed for temporary file " + pathToUtf8(temp));
        }
        written += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        ::unlink(temp.c_str());
        throwError("fsync failed for temporary file " + pathToUtf8(temp));
    }
    ::fchmod(fd, static_cast<mode_t>(mode));
    ::close(fd);
    if (::rename(temp.c_str(), path.c_str()) != 0) {
        ::unlink(temp.c_str());
        throwError("cannot install file " + pathToUtf8(path));
    }
    fsyncDirectory(path.parent_path());
#endif
}

void atomicWriteFile(const fs::path& path, const std::string& data, uint32_t mode) {
    atomicWriteFile(path, data.data(), data.size(), mode);
}

void fsyncFile(const fs::path& path) {
#ifndef _WIN32
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
#else
    HANDLE h = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(h);
        CloseHandle(h);
    }
#endif
}

void fsyncDirectory(const fs::path& path) {
#ifndef _WIN32
    if (path.empty()) return;
    int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
#else
    (void)path;
#endif
}

void copyFileDurable(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::copy_file(from, to, fs::copy_options::overwrite_existing, ec);
    if (ec) throwError("cannot copy " + pathToUtf8(from) + " to " + pathToUtf8(to) + ": " + ec.message());
    fsyncFile(to);
    const auto meta = statPath(from);
    if (meta && !meta->symlink && !meta->directory) setPathMode(to, meta->mode);
}

void secureEraseFile(const fs::path& path) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        fs::remove(path, ec);
        return;
    }
#ifdef _WIN32
    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    if (file) {
        file.seekp(0, std::ios::end);
        const auto size = static_cast<std::streamoff>(file.tellp());
        file.seekp(0, std::ios::beg);
        std::vector<char> zeros(1024 * 1024, 0);
        std::streamoff left = size;
        while (left > 0) {
            const auto chunk = static_cast<std::streamsize>(std::min<std::streamoff>(left, zeros.size()));
            file.write(zeros.data(), chunk);
            left -= chunk;
        }
        file.flush();
    }
    file.close();
#else
    int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st {};
        if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            std::vector<char> zeros(1024 * 1024, 0);
            off_t left = st.st_size;
            while (left > 0) {
                const size_t chunk = static_cast<size_t>(std::min<off_t>(left, zeros.size()));
                ssize_t n = ::write(fd, zeros.data(), chunk);
                if (n <= 0) break;
                left -= n;
            }
            ::fsync(fd);
        }
        ::close(fd);
    }
#endif
    fs::remove(path, ec);
}

bool isSafeComponent(const std::string& component) {
    if (component.empty() || component == "." || component == "..") return false;
    if (component.find('\0') != std::string::npos) return false;
    if (component.find('/') != std::string::npos) return false;
#ifdef _WIN32
    if (component.find('\\') != std::string::npos) return false;
    if (component.back() == ' ' || component.back() == '.') return false;
    static constexpr const char* reserved[] = {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
    std::string base = component;
    const auto dot = base.find('.');
    if (dot != std::string::npos) base = base.substr(0, dot);
    for (const char* item : reserved) {
        if (lowerAscii(base) == lowerAscii(item)) return false;
    }
#endif
    return true;
}

void validateRelativePath(const std::string& rel_path) {
    if (rel_path.empty()) return;
    size_t start = 0;
    while (start <= rel_path.size()) {
        size_t slash = rel_path.find('/', start);
        const std::string piece =
            rel_path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        if (!isSafeComponent(piece)) throwError("unsafe path component: " + piece);
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
}

std::string normalizeRelInput(std::string path) {
#ifdef _WIN32
    std::replace(path.begin(), path.end(), '\\', '/');
#endif
    while (!path.empty() && path.front() == '/') path.erase(path.begin());
    while (!path.empty() && path.back() == '/') path.pop_back();
    std::string out;
    size_t start = 0;
    while (start <= path.size()) {
        size_t slash = path.find('/', start);
        std::string piece =
            path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        if (!piece.empty() && piece != ".") {
            if (piece == "..") throwError("unsafe relative path");
            if (!out.empty()) out.push_back('/');
            out += piece;
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return out;
}

fs::path safeJoin(const fs::path& root, const std::string& rel_path) {
    validateRelativePath(rel_path);
    fs::path out = root;
    if (!rel_path.empty()) out /= relFromUtf8(rel_path);
    if (!pathIsWithin(out, root)) throwError("path escapes output root");
    return out;
}

void requireSafeOutputPath(const fs::path& output_root, const fs::path& candidate) {
    if (!pathIsWithin(candidate, output_root)) throwError("path escapes output root");
}

bool pathIsWithin(const fs::path& child, const fs::path& parent) {
    std::error_code ec;
    fs::path c = fs::absolute(child, ec).lexically_normal();
    if (ec) c = child.lexically_normal();
    fs::path p = fs::absolute(parent, ec).lexically_normal();
    if (ec) p = parent.lexically_normal();
    auto ci = c.begin();
    auto pi = p.begin();
    for (; pi != p.end(); ++pi, ++ci) {
        if (ci == c.end() || *ci != *pi) return false;
    }
    return true;
}

fs::path weaklyCanonical(const fs::path& path) {
    std::error_code ec;
    fs::path result = fs::weakly_canonical(path, ec);
    if (ec) result = fs::absolute(path, ec);
    if (ec) result = path;
    return result;
}

fs::path userConfigDirectory() {
#ifdef _WIN32
    if (const char* appdata = std::getenv("APPDATA"); appdata && *appdata) {
        return pathFromUtf8(appdata);
    }
    return pathFromUtf8("C:\\Users\\Public\\AppData\\Roaming");
#else
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) {
        return pathFromUtf8(xdg);
    }
    if (const char* home = std::getenv("HOME"); home && *home) {
        return pathFromUtf8(home) / ".config";
    }
    return fs::path("/tmp");
#endif
}

void throwError(const std::string& message) { throw std::runtime_error(message); }

} // namespace treecrypt::util
