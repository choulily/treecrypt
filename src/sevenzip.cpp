#include "sevenzip.h"

#include <algorithm>
#include <cstdlib>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "process.h"
#include "util.h"

#ifdef _WIN32
#  define NOMINMAX
#  include <windows.h>
#  include <io.h>
#else
#  include <unistd.h>
#endif

namespace treecrypt {

namespace fs = std::filesystem;

namespace {
bool isExecutableFile(const fs::path& path) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) return false;
#ifdef _WIN32
    return true;
#else
    return ::access(path.c_str(), X_OK) == 0;
#endif
}

std::vector<std::string> splitPathList(const std::string& value) {
#ifdef _WIN32
    constexpr char sep = ';';
#else
    constexpr char sep = ':';
#endif
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= value.size()) {
        size_t pos = value.find(sep, start);
        std::string piece = value.substr(start, pos == std::string::npos ? std::string::npos : pos - start);
        if (!piece.empty()) out.push_back(piece);
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return out;
}

fs::path executableDirectory() {
#ifdef _WIN32
    std::wstring buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length > 0 && length < buffer.size()) {
        buffer.resize(length);
        return fs::path(buffer).parent_path();
    }
    return {};
#else
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    return ec ? fs::path() : self.parent_path();
#endif
}

std::string redactOutput(std::string output) {
    // Never allow an accidental password echo to reach logs. 7-Zip does not
    // echo passwords on success, but errors from wrappers might.
    const std::string marker = "-p";
    size_t pos = 0;
    while ((pos = output.find(marker, pos)) != std::string::npos) {
        size_t end = output.find(' ', pos);
        if (end == std::string::npos) end = output.size();
        output.replace(pos, end - pos, "-p[redacted]");
        pos += 12;
    }
    return output;
}
} // namespace

SevenZip::SevenZip(fs::path executable) : executable_(std::move(executable)) {}

fs::path SevenZip::locate(const std::string& explicit_path) {
    if (!explicit_path.empty()) {
        fs::path p = util::pathFromUtf8(explicit_path);
        if (isExecutableFile(p)) return p;
        throw std::runtime_error("7-Zip executable not found: " + explicit_path);
    }
    if (const char* env = std::getenv("TREECRYPT_7Z"); env && *env) {
        fs::path p = util::pathFromUtf8(env);
        if (isExecutableFile(p)) return p;
        throw std::runtime_error("TREECRYPT_7Z does not point to an executable: " + std::string(env));
    }
    std::vector<std::string> names;
#ifdef _WIN32
    names = {"7z.exe", "7zz.exe", "7za.exe", "7zr.exe"};
#else
    names = {"7z", "7zz", "7za", "7zr"};
#endif
    // Prefer a 7-Zip binary shipped next to treecrypt. This makes the Windows
    // package self-contained when 7zr.exe is placed in the same directory.
    const fs::path beside = executableDirectory();
    if (!beside.empty()) {
        for (const auto& name : names) {
            const fs::path candidate = beside / util::pathFromUtf8(name);
            if (isExecutableFile(candidate)) return candidate;
        }
    }
    if (const char* path_env = std::getenv("PATH"); path_env && *path_env) {
        for (const auto& dir : splitPathList(path_env)) {
            for (const auto& name : names) {
                fs::path candidate = util::pathFromUtf8(dir) / util::pathFromUtf8(name);
                if (isExecutableFile(candidate)) return candidate;
            }
        }
    }
#ifdef _WIN32
    const std::vector<fs::path> fixed = {
        fs::path("C:\\Program Files\\7-Zip\\7z.exe"),
        fs::path("C:\\Program Files (x86)\\7-Zip\\7z.exe")};
    for (const auto& candidate : fixed) {
        if (isExecutableFile(candidate)) return candidate;
    }
#endif
    throw std::runtime_error(
        "7-Zip was not found. Install 7-Zip or pass --7z /path/to/7z "
        "(or set TREECRYPT_7Z).");
}

std::string SevenZip::queryVersion(const fs::path& executable) {
    auto result = util::runProcess(executable, {"i"}, fs::current_path(), {}, 15000, 128 * 1024);
    if (!result.started) throw std::runtime_error(result.error);
    std::istringstream in(result.output);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find("7-Zip") != std::string::npos) return line;
    }
    return result.output.substr(0, 200);
}

void SevenZip::requireSuccess(
    const std::string& operation,
    const util::ProcessResult& result,
    const fs::path& archive_path) const {
    if (result.started && !result.timed_out && result.exit_code == 0) return;
    std::string message = "7-Zip " + operation + " failed for " + util::pathToUtf8(archive_path);
    if (result.timed_out) message += " (timed out)";
    else if (result.started) message += " (exit " + std::to_string(result.exit_code) + ")";
    if (!result.error.empty()) message += ": " + result.error;
    const std::string output = redactOutput(result.output);
    if (!output.empty()) message += "\n" + output;
    throw std::runtime_error(message);
}

void SevenZip::add(
    const fs::path& working_directory,
    const fs::path& archive_path,
    const std::vector<std::string>& files,
    const std::string& password,
    int compression_level,
    int threads) {
    if (password.empty()) throw std::runtime_error("refusing to create an archive without a password");
    if (files.empty()) throw std::runtime_error("refusing to create an empty archive group");
    std::vector<std::string> args;
    args.push_back("a");
    args.push_back("-t7z");
    args.push_back("-y");
    args.push_back("-bd");
    args.push_back("-mhe=on");
    args.push_back("-mx=" + std::to_string(std::clamp(compression_level, 0, 9)));
    if (threads > 0) args.push_back("-mmt=" + std::to_string(threads));
    else args.push_back("-mmt=on");
    args.push_back("-p" + password);
    args.push_back("-sccUTF-8");
    args.push_back("--");
    args.push_back(util::pathToUtf8(archive_path));
    for (const auto& file : files) args.push_back(file);
    auto result = util::runProcess(executable_, args, working_directory, {}, 0, 512 * 1024);
    requireSuccess("archive creation", result, archive_path);
}

void SevenZip::test(const fs::path& archive_path, const std::string& password) {
    if (password.empty()) throw std::runtime_error("refusing to test an archive without a password");
    std::vector<std::string> args = {
        "t", "-y", "-bd", "-p" + password, "-sccUTF-8", "--",
        util::pathToUtf8(archive_path)};
    auto result = util::runProcess(executable_, args, fs::current_path(), {}, 0, 512 * 1024);
    requireSuccess("archive test", result, archive_path);
}

void SevenZip::extract(
    const fs::path& archive_path,
    const std::string& password,
    const fs::path& output_directory) {
    if (password.empty()) throw std::runtime_error("refusing to extract an archive without a password");
    std::vector<std::string> args = {
        "x", "-y", "-bd", "-p" + password,
        "-o" + util::pathToUtf8(output_directory), "-sccUTF-8", "--",
        util::pathToUtf8(archive_path)};
    auto result = util::runProcess(executable_, args, fs::current_path(), {}, 0, 512 * 1024);
    requireSuccess("archive extraction", result, archive_path);
}

std::vector<std::string> SevenZip::list(
    const fs::path& archive_path,
    const std::string& password) {
    std::vector<std::string> args = {
        "l", "-slt", "-ba", "-y", "-bd", "-p" + password, "-sccUTF-8", "--",
        util::pathToUtf8(archive_path)};
    auto result = util::runProcess(executable_, args, fs::current_path(), {}, 0, 16 * 1024 * 1024);
    requireSuccess("archive listing", result, archive_path);
    std::vector<std::string> paths;
    std::istringstream in(result.output);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("Path = ", 0) == 0) {
            paths.push_back(line.substr(7));
        }
    }
    return paths;
}

std::optional<fs::path> findSevenZip(const std::string& explicit_path) {
    try {
        return SevenZip::locate(explicit_path);
    } catch (...) {
        return std::nullopt;
    }
}

bool isSevenZipUsable(const fs::path& exe, std::string* version) {
    try {
        const std::string line = SevenZip::queryVersion(exe);
        if (line.find("7-Zip") == std::string::npos) return false;
        if (version) *version = line;
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace treecrypt
