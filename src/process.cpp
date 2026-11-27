#include "process.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <sstream>
#include <thread>

#include "util.h"

#ifdef _WIN32
#  define NOMINMAX
#  include <windows.h>
#else
#  include <csignal>
#  include <fcntl.h>
#  include <sys/types.h>
#  include <sys/wait.h>
#  include <unistd.h>
extern char** environ;
#endif

namespace treecrypt::util {

namespace {

int timeoutOrDefault(int timeout_ms) {
    return timeout_ms > 0 ? timeout_ms : 0;
}

std::string readLogCapped(const std::filesystem::path& path, size_t max_output) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string out;
    out.resize(max_output);
    in.read(out.data(), static_cast<std::streamsize>(out.size()));
    out.resize(static_cast<size_t>(in.gcount()));
    if (in.peek() != std::ifstream::traits_type::eof()) {
        out += "\n[treecrypt: process output truncated]";
    }
    return out;
}

#ifdef _WIN32
std::wstring widen(const std::string& text) {
    if (text.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), needed);
    return out;
}

std::string narrow(const std::wstring& text) {
    if (text.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring quoteWindowsArg(const std::wstring& arg) {
    if (arg.empty()) return L"\"\"";
    if (arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            backslashes = 0;
            out.push_back(ch);
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring buildCommandLine(const std::filesystem::path& program, const std::vector<std::string>& args) {
    std::wstring line = quoteWindowsArg(program.wstring());
    for (const auto& arg : args) {
        line.push_back(L' ');
        line += quoteWindowsArg(widen(arg));
    }
    return line;
}

std::vector<wchar_t> buildEnvironment(const std::vector<std::pair<std::string, std::string>>& overrides) {
    std::vector<std::pair<std::wstring, std::wstring>> entries;
    LPWCH block = GetEnvironmentStringsW();
    if (block) {
        for (LPWCH p = block; *p; p += std::wcslen(p) + 1) {
            std::wstring entry(p);
            const auto eq = entry.find(L'=');
            if (eq == std::wstring::npos) continue;
            entries.emplace_back(entry.substr(0, eq), entry.substr(eq + 1));
        }
        FreeEnvironmentStringsW(block);
    }
    for (const auto& [key, value] : overrides) {
        const std::wstring wkey = widen(key);
        const std::wstring wvalue = widen(value);
        bool found = false;
        for (auto& entry : entries) {
            if (_wcsicmp(entry.first.c_str(), wkey.c_str()) == 0) {
                entry.second = wvalue;
                found = true;
                break;
            }
        }
        if (!found) entries.emplace_back(wkey, wvalue);
    }
    size_t total = 1;
    for (const auto& entry : entries) total += entry.first.size() + 1 + entry.second.size() + 1;
    std::vector<wchar_t> out(total + 1, L'\0');
    size_t pos = 0;
    for (const auto& entry : entries) {
        const std::wstring joined = entry.first + L"=" + entry.second;
        std::memcpy(out.data() + pos, joined.data(), joined.size() * sizeof(wchar_t));
        pos += joined.size();
        out[pos++] = L'\0';
    }
    out[pos] = L'\0';
    return out;
}

ProcessResult runProcessWindows(
    const std::filesystem::path& program,
    const std::vector<std::string>& args,
    const std::filesystem::path& cwd,
    const std::vector<std::pair<std::string, std::string>>& env,
    int timeout_ms,
    size_t max_output) {
    ProcessResult result;
    const auto log_path = std::filesystem::temp_directory_path() / ("treecrypt-proc-" + randomHex(8) + ".log");
    HANDLE log = CreateFileW(
        log_path.c_str(), GENERIC_WRITE | GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (log == INVALID_HANDLE_VALUE) {
        result.error = "cannot create process log";
        return result;
    }
    CloseHandle(log);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    // The child writes stdout/stderr through this handle. It must have
    // GENERIC_WRITE access; a read-only handle produces silent empty output.
    HANDLE child_output = CreateFileW(
        log_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
        FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (child_output == INVALID_HANDLE_VALUE) {
        result.error = "cannot open process log for child";
        std::error_code ec;
        std::filesystem::remove(log_path, ec);
        return result;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = child_output;
    si.hStdError = child_output;
    PROCESS_INFORMATION pi{};
    std::wstring command = buildCommandLine(program, args);
    std::vector<wchar_t> env_block = buildEnvironment(env);
    std::wstring cwd_w = cwd.wstring();
    const DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    BOOL ok = CreateProcessW(
        nullptr, command.data(), nullptr, nullptr, TRUE, flags, env_block.data(),
        cwd.empty() ? nullptr : cwd_w.c_str(), &si, &pi);
    if (!ok) {
        result.error = "cannot start process (error " + std::to_string(GetLastError()) + ")";
        CloseHandle(child_output);
        std::error_code ec;
        std::filesystem::remove(log_path, ec);
        return result;
    }
    result.started = true;
    CloseHandle(child_output);
    const DWORD wait = WaitForSingleObject(pi.hProcess, timeout_ms > 0 ? static_cast<DWORD>(timeout_ms) : INFINITE);
    if (wait == WAIT_TIMEOUT) {
        result.timed_out = true;
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    result.exit_code = static_cast<int>(code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    result.output = readLogCapped(log_path, max_output);
    std::error_code ec;
    std::filesystem::remove(log_path, ec);
    return result;
}
#else
ProcessResult runProcessPosix(
    const std::filesystem::path& program,
    const std::vector<std::string>& args,
    const std::filesystem::path& cwd,
    const std::vector<std::pair<std::string, std::string>>& env,
    int timeout_ms,
    size_t max_output) {
    ProcessResult result;
    const auto log_path = std::filesystem::temp_directory_path() / ("treecrypt-proc-" + randomHex(8) + ".log");
    int log_fd = ::open(log_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (log_fd < 0) {
        result.error = "cannot create process log";
        return result;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        result.error = "fork failed";
        ::close(log_fd);
        ::unlink(log_path.c_str());
        return result;
    }
    if (pid == 0) {
        ::dup2(log_fd, STDOUT_FILENO);
        ::dup2(log_fd, STDERR_FILENO);
        if (log_fd > STDERR_FILENO) ::close(log_fd);
        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) _exit(127);
        for (const auto& [key, value] : env) {
            if (::setenv(key.c_str(), value.c_str(), 1) != 0) _exit(127);
        }
        std::vector<char*> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char*>(program.c_str()));
        for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        ::execvp(program.c_str(), argv.data());
        _exit(127);
    }
    result.started = true;
    int status = 0;
    bool finished = false;
    const auto start = std::chrono::steady_clock::now();
    while (true) {
        pid_t wait_result = ::waitpid(pid, &status, WNOHANG);
        if (wait_result == pid) {
            finished = true;
            break;
        }
        if (wait_result < 0) {
            result.error = "waitpid failed";
            break;
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - start)
                                 .count();
        if (timeout_ms > 0 && elapsed > timeout_ms) {
            result.timed_out = true;
            ::kill(pid, SIGTERM);
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            finished = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (finished) {
        if (WIFEXITED(status)) {
            result.exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            result.exit_code = 128 + WTERMSIG(status);
        }
    }
    result.output = readLogCapped(log_path, max_output);
    ::close(log_fd);
    ::unlink(log_path.c_str());
    return result;
}
#endif

} // namespace

ProcessResult runProcess(
    const std::filesystem::path& program,
    const std::vector<std::string>& args,
    const std::filesystem::path& working_directory,
    const std::vector<std::pair<std::string, std::string>>& environment,
    int timeout_ms,
    size_t max_output) {
#ifdef _WIN32
    return runProcessWindows(program, args, working_directory, environment, timeoutOrDefault(timeout_ms), max_output);
#else
    return runProcessPosix(program, args, working_directory, environment, timeoutOrDefault(timeout_ms), max_output);
#endif
}

ProcessResult runShellCommand(
    const std::string& command,
    const std::filesystem::path& working_directory,
    const std::vector<std::pair<std::string, std::string>>& environment,
    int timeout_ms,
    size_t max_output) {
#ifdef _WIN32
    return runProcess(
        std::filesystem::path(L"C:\\Windows\\System32\\cmd.exe"),
        {"/d", "/s", "/c", command}, working_directory, environment, timeout_ms, max_output);
#else
    return runProcess(
        std::filesystem::path("/bin/sh"), {"-c", command}, working_directory, environment, timeout_ms,
        max_output);
#endif
}

std::string shellQuotePosix(const std::string& value) {
    std::string out = "'";
    for (char c : value) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

} // namespace treecrypt::util
