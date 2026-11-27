#pragma once

#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace treecrypt::util {

struct ProcessResult {
    bool started = false;
    int exit_code = -1;
    bool timed_out = false;
    std::string output; // combined stdout/stderr, possibly capped
    std::string error;
};

ProcessResult runProcess(
    const std::filesystem::path& program,
    const std::vector<std::string>& args,
    const std::filesystem::path& working_directory,
    const std::vector<std::pair<std::string, std::string>>& environment = {},
    int timeout_ms = 0,
    size_t max_output = 256 * 1024);

ProcessResult runShellCommand(
    const std::string& command,
    const std::filesystem::path& working_directory,
    const std::vector<std::pair<std::string, std::string>>& environment = {},
    int timeout_ms = 0,
    size_t max_output = 256 * 1024);

std::string shellQuotePosix(const std::string& value);

} // namespace treecrypt::util
