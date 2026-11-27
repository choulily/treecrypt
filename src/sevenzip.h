#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace treecrypt {

namespace util { struct ProcessResult; }

class SevenZip {
public:
    explicit SevenZip(std::filesystem::path executable);

    const std::filesystem::path& executable() const { return executable_; }

    // cwd-relative file names, archived with encrypted headers.
    void add(
        const std::filesystem::path& working_directory,
        const std::filesystem::path& archive_path,
        const std::vector<std::string>& files,
        const std::string& password,
        int compression_level,
        int threads);

    void test(const std::filesystem::path& archive_path, const std::string& password);
    void extract(
        const std::filesystem::path& archive_path,
        const std::string& password,
        const std::filesystem::path& output_directory);
    std::vector<std::string> list(
        const std::filesystem::path& archive_path,
        const std::string& password);

    static std::filesystem::path locate(const std::string& explicit_path = {});
    static std::string queryVersion(const std::filesystem::path& executable);

private:
    void requireSuccess(
        const std::string& operation,
        const struct util::ProcessResult& result,
        const std::filesystem::path& archive_path) const;

    std::filesystem::path executable_;
};

} // namespace treecrypt
