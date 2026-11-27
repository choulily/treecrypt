#include <algorithm>
#include <atomic>
#include <cctype>
#include <csignal>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#  include <sys/stat.h>
#endif

#include "process.h"
#include "sevenzip.h"
#include "treecrypt/treecrypt.h"
#include "util.h"

#ifdef _WIN32
#  include <conio.h>
#  include <io.h>
#else
#  include <signal.h>
#  include <termios.h>
#  include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;
using treecrypt::EncryptMode;
using treecrypt::EncryptOptions;
using treecrypt::PartInfo;

constexpr int kExitUsage = 2;

struct UsageError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Options {
    std::string command;
    std::vector<std::string> positional;
    std::map<std::string, std::vector<std::string>> values;
    std::set<std::string> flags;

    bool has(const std::string& name) const {
        return flags.count(name) != 0 || values.count(name) != 0;
    }
    bool flag(const std::string& name) const { return flags.count(name) != 0; }
    std::string value(const std::string& name, const std::string& fallback = {}) const {
        auto it = values.find(name);
        if (it == values.end() || it->second.empty()) return fallback;
        return it->second.back();
    }
    std::vector<std::string> all(const std::string& name) const {
        auto it = values.find(name);
        return it == values.end() ? std::vector<std::string>{} : it->second;
    }
};

const std::set<std::string> kFlagOptions = {
    "json", "quiet", "verbose", "in-place", "no-verify", "no-sidecar",
    "no-restore-times", "overwrite", "shred", "incremental", "once", "force",
    "auto-key", "upload-required", "help", "version"};

const std::set<std::string> kValueOptions = {
    "passphrase-file", "passphrase-env", "keyfile", "auto-key-path", "7z",
    "solo-size", "group-size", "part-size", "sidecar-max", "compression",
    "threads", "upload-cmd", "upload-jobs", "interval", "settle-seconds",
    "search", "path", "output", "mode"};

void printUsage(std::ostream& out) {
    out << "treecrypt " << treecrypt::versionString()
        << " - chunked, encrypted folder-tree vaults\n" << R"(
USAGE
  treecrypt encrypt [options] <source-dir> [encrypted-dir]
  treecrypt decrypt [options] <vault-or-encrypted-dir> [output-dir]
  treecrypt list    [options] <vault-or-encrypted-dir>
  treecrypt info    [options] <vault-or-encrypted-dir>
  treecrypt verify  [options] <vault-or-encrypted-dir>
  treecrypt watch   [options] <source-dir> <encrypted-dir>
  treecrypt keygen  <key-file>
  treecrypt gui     [vault-or-encrypted-dir]

The default encrypted destination is <source-dir>.treecrypt. The lookup
database lives at <encrypted-dir>/.treecrypt/treecrypt.db. The database holds
the original-name mapping (encrypted), per-archive random passwords (wrapped by
the master key), hashes, and part manifests.

KEY OPTIONS (never put a passphrase on the command line)
  --keyfile FILE        Raw 32-byte master key file (mode 0600).
  --auto-key            Load/create the default raw key file outside the tree:
                        Linux: $XDG_CONFIG_HOME/treecrypt/auto.key (~/.config)
                        Windows: %APPDATA%\treecrypt\auto.key
  --auto-key-path FILE  Explicit raw key file for --auto-key.
  --passphrase-file F   Read the passphrase from the first line of F (mode 0600).
  --passphrase-env VAR  Read the vault passphrase from environment variable VAR.
  If no key/passphrase option is given and stdin is a terminal, TreeCrypt
  prompts. A newly created passphrase vault is prompted twice.

ENCRYPTION OPTIONS
  --in-place            Encrypt into the source tree, remove originals, and
                        rename directories. Root directory name remains.
  --incremental         Add new/changed files to an existing vault.
  --solo-size SIZE      Files >= SIZE get their own archive (default 20MiB).
  --group-size SIZE     Pack smaller files into archives of at most SIZE source
                        bytes, per source directory (default 20MiB).
  --part-size SIZE      Finalize upload parts at SIZE encrypted bytes; 0 = one
                        part at the end (default 512MiB). A single archive plus
                        its sidecar is indivisible and may exceed SIZE.
  --sidecar-max SIZE    For archives <= SIZE, also write a second encrypted
                        7z copy alongside (default 200MiB; 0 disables).
                        The copy uses the same random password and doubles
                        storage for that archive; it is never password-free.
  --no-sidecar          Disable sidecar copies.
  --compression N       7z compression level 0..9 (default 5).
  --threads N          7z worker threads; 0 = 7z default.
  --7z PATH             Path to the 7z/7zz/7za executable.
  --no-verify           Skip the post-creation 7z integrity test (not advised).
  --overwrite           Allow a non-empty copy destination.
  --shred               In-place: best-effort overwrite of source bytes before
                        unlink (not a guarantee on SSD/journaled filesystems).
  --settle-seconds N    Incremental/watch: skip files modified in the last N s.
  --upload-cmd CMD      Run CMD asynchronously after each ready part. The
                        manifest path is in $TREECRYPT_MANIFEST and also replaces
                        the literal {manifest}; env vars TREECRYPT_PART,
                        TREECRYPT_ROOT, TREECRYPT_DB are provided.
  --upload-jobs N       Concurrent upload commands (default 2).
  --upload-required     Return failure if any upload command fails.

LOOKUP/DECRYPT OPTIONS
  --search TEXT         Substring filter (original paths); decrypt uses all hits.
  --path REL            Decrypt one file at REL (repeatable).
  --output DIR          Output directory (or use the positional argument).
  --overwrite           Replace existing output files.
  --no-verify           Skip archive SHA-256 checks (extracted-file hashes are
                        always checked).
  --no-sidecar          Never fall back to sidecar copies.
  --no-restore-times    Do not restore file/directory mtimes.
  --json                Machine-readable output (list/info/verify).
  --quiet / --verbose   Less or more progress output.

SIZE UNITS
  B, K/KiB, M/MiB, G/GiB, T/TiB. Examples: 20M, 512MiB, 20971520.

EXAMPLES
  treecrypt keygen /secure/offline/tree.key
  treecrypt encrypt --keyfile /secure/offline/tree.key ~/Photos
  treecrypt list ~/Photos.treecrypt --search 2024
  treecrypt decrypt --keyfile /secure/offline/tree.key ~/Photos.treecrypt ~/Restored
  treecrypt encrypt --auto-key --part-size 256M --upload-cmd \
      'rclone copy "$TREECRYPT_MANIFEST" remote:parts' ~/Data ~/Data.treecrypt
  treecrypt watch --auto-key --interval 30 --settle-seconds 5 ~/Data ~/Data.treecrypt

NOTES
  * 7-Zip is required at runtime (7z, 7zz, or 7za).
  * Archives always use AES-256 with encrypted 7z headers (-mhe=on). Names in
    the encrypted tree and in the database are random/gibberish or AEAD blobs.
  * The key file is not protected by a passphrase. Keep it outside the tree.
  * The source root may not contain a directory named .treecrypt; that name is
    reserved for vault metadata.
  * An offsite copy should contain the encrypted tree plus a secure backup of
    the database and key material; losing them makes decryption impossible.
  * Windows builds are headless encryption/library builds (no Qt GUI).
)";
}

std::uint64_t parseSize(const std::string& text, const std::string& option) {
    if (text.empty()) throw UsageError(option + " requires a size");
    std::string number;
    std::string suffix;
    size_t i = 0;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) number.push_back(text[i++]);
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
    suffix = text.substr(i);
    std::transform(suffix.begin(), suffix.end(), suffix.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (number.empty()) throw UsageError("invalid size for " + option + ": " + text);
    std::uint64_t multiplier = 1;
    if (suffix.empty() || suffix == "b") multiplier = 1;
    else if (suffix == "k" || suffix == "kb" || suffix == "kib") multiplier = 1024ull;
    else if (suffix == "m" || suffix == "mb" || suffix == "mib") multiplier = 1024ull * 1024ull;
    else if (suffix == "g" || suffix == "gb" || suffix == "gib") multiplier = 1024ull * 1024ull * 1024ull;
    else if (suffix == "t" || suffix == "tb" || suffix == "tib") multiplier = 1024ull * 1024ull * 1024ull * 1024ull;
    else throw UsageError("invalid size suffix for " + option + ": " + text);
    try {
        const std::uint64_t value = std::stoull(number);
        if (value > UINT64_MAX / multiplier) throw UsageError("size overflows for " + option);
        return value * multiplier;
    } catch (const std::exception&) {
        throw UsageError("invalid size for " + option + ": " + text);
    }
}

int parseInt(const std::string& text, const std::string& option, int min, int max) {
    try {
        const int value = std::stoi(text);
        if (value < min || value > max) throw UsageError(option + " is out of range");
        return value;
    } catch (const UsageError&) {
        throw;
    } catch (...) {
        throw UsageError("invalid integer for " + option + ": " + text);
    }
}

Options parseArguments(int argc, char** argv) {
    Options options;
    if (argc < 2) throw UsageError("missing command");
    if (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h") {
        options.flags.insert("help");
        options.command = "help";
        return options;
    }
    if (std::string(argv[1]) == "--version" || std::string(argv[1]) == "-V") {
        options.flags.insert("version");
        options.command = "version";
        return options;
    }
    options.command = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--") {
            for (++i; i < argc; ++i) options.positional.emplace_back(argv[i]);
            break;
        }
        if (arg == "-h" || arg == "--help") {
            options.flags.insert("help");
            continue;
        }
        if (arg == "-V" || arg == "--version") {
            options.flags.insert("version");
            continue;
        }
        if (arg.size() > 2 && arg[0] == '-' && arg[1] == '-') {
            std::string name = arg.substr(2);
            std::string value;
            bool has_value = false;
            const auto eq = name.find('=');
            if (eq != std::string::npos) {
                value = name.substr(eq + 1);
                name = name.substr(0, eq);
                has_value = true;
            }
            if (name == "solo-threshold") name = "solo-size";
            else if (name == "group-limit") name = "group-size";
            else if (name == "parts-size") name = "part-size";
            else if (name == "sidecar-limit") name = "sidecar-max";
            if (kFlagOptions.count(name)) {
                if (has_value) throw UsageError("--" + name + " does not take a value");
                if (name == "auto-key") options.flags.insert("auto-key");
                else options.flags.insert(name);
                continue;
            }
            if (kValueOptions.count(name)) {
                if (!has_value) {
                    if (i + 1 >= argc) throw UsageError("--" + name + " requires a value");
                    value = argv[++i];
                }
                options.values[name].push_back(value);
                continue;
            }
            throw UsageError("unknown option: --" + name);
        }
        if (arg.size() >= 1 && arg[0] == '-' && arg != "-") {
            throw UsageError("unknown option: " + arg);
        }
        options.positional.push_back(arg);
    }
    return options;
}

bool stdinIsTty() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0;
#else
    return ::isatty(STDIN_FILENO) != 0;
#endif
}

std::string readHiddenLine(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string value;
#ifdef _WIN32
    while (true) {
        int c = _getch();
        if (c == '\r' || c == '\n') break;
        if (c == 8) {
            if (!value.empty()) value.pop_back();
        } else if (c == 3) {
            std::cout << "\n";
            throw UsageError("passphrase entry canceled");
        } else if (c >= 32) {
            value.push_back(static_cast<char>(c));
        }
    }
    std::cout << "\n";
#else
    termios old_settings{};
    if (tcgetattr(STDIN_FILENO, &old_settings) != 0) {
        throw UsageError("cannot disable terminal echo for passphrase prompt");
    }
    termios new_settings = old_settings;
    new_settings.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &new_settings);
    int c = 0;
    while ((c = std::getchar()) != EOF && c != '\n') {
        if (c == '\r') continue;
        if (c == 127 || c == 8) {
            if (!value.empty()) value.pop_back();
        } else {
            value.push_back(static_cast<char>(c));
        }
    }
    tcsetattr(STDIN_FILENO, TCSANOW, &old_settings);
    std::cout << "\n";
    if (c == EOF && value.empty()) throw UsageError("no passphrase supplied");
#endif
    if (value.empty()) throw UsageError("empty passphrase is not allowed");
    return value;
}

std::string passphraseFromFile(const fs::path& path) {
#ifndef _WIN32
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) {
        throw UsageError("cannot stat passphrase file: " + treecrypt::pathToUtf8(path));
    }
    if ((st.st_mode & 0077) != 0) {
        throw UsageError("passphrase file permissions are too open (require chmod 600): " +
                         treecrypt::pathToUtf8(path));
    }
#endif
    std::ifstream in(path, std::ios::binary);
    if (!in) throw UsageError("cannot read passphrase file: " + treecrypt::pathToUtf8(path));
    std::string line;
    std::getline(in, line);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    if (line.empty()) throw UsageError("passphrase file is empty");
    return line;
}

std::string getPassphrase(const Options& options, bool creating) {
    if (!options.value("passphrase-file").empty()) {
        return passphraseFromFile(treecrypt::pathFromUtf8(options.value("passphrase-file")));
    }
    if (!options.value("passphrase-env").empty()) {
        const char* value = std::getenv(options.value("passphrase-env").c_str());
        if (!value || !*value) throw UsageError("passphrase environment variable is empty or unset");
        return value;
    }
    if (!stdinIsTty()) {
        throw UsageError(
            "no passphrase source; use --passphrase-file, --passphrase-env, --keyfile, or --auto-key");
    }
    const std::string first = readHiddenLine("Passphrase: ");
    if (creating) {
        const std::string second = readHiddenLine("Repeat passphrase: ");
        if (first != second) throw UsageError("passphrases do not match");
    }
    return first;
}

fs::path chooseAutoKeyPath(const Options& options) {
    if (!options.value("auto-key-path").empty()) {
        return treecrypt::pathFromUtf8(options.value("auto-key-path"));
    }
    return treecrypt::util::userConfigDirectory() / "treecrypt" / "auto.key";
}

void ensureKeyPathOutsideTree(const fs::path& key_path, const fs::path& source, const fs::path& root) {
    const fs::path key = treecrypt::util::weaklyCanonical(key_path);
    if (treecrypt::util::pathIsWithin(key, source) || treecrypt::util::pathIsWithin(key, root)) {
        throw UsageError(
            "key file must be stored outside the source and encrypted tree: " +
            treecrypt::pathToUtf8(key_path));
    }
}

struct VaultKey {
    std::optional<fs::path> key_file;
    bool auto_key = false;
    bool use_passphrase = false;
};

VaultKey selectKey(const Options& options, bool encryption) {
    VaultKey key;
    const bool has_keyfile = !options.value("keyfile").empty();
    const bool has_auto = options.flag("auto-key") || !options.value("auto-key-path").empty();
    const bool has_passphrase =
        !options.value("passphrase-file").empty() || !options.value("passphrase-env").empty();
    const int count = (has_keyfile ? 1 : 0) + (has_auto ? 1 : 0) + (has_passphrase ? 1 : 0);
    if (count > 1) throw UsageError("choose exactly one key source (--keyfile, --auto-key, or passphrase)");
    if (has_keyfile) {
        key.key_file = treecrypt::pathFromUtf8(options.value("keyfile"));
    } else if (has_auto) {
        key.auto_key = true;
        key.key_file = chooseAutoKeyPath(options);
    } else if (has_passphrase || stdinIsTty()) {
        key.use_passphrase = true;
    } else {
        (void)encryption;
        throw UsageError(
            "no key material. Use --keyfile, --auto-key, --passphrase-file, or --passphrase-env");
    }
    return key;
}

std::optional<treecrypt::MasterKey> loadOrCreateKey(
    const VaultKey& source,
    bool creating,
    std::string* error) {
    if (!source.key_file) {
        if (error) *error = "no key file configured";
        return std::nullopt;
    }
    std::error_code ec;
    const bool exists = fs::is_regular_file(*source.key_file, ec);
    if (exists) return treecrypt::loadKeyFile(*source.key_file, error);
    if (!creating || !source.auto_key) {
        if (error) *error = "key file not found: " + treecrypt::pathToUtf8(*source.key_file);
        return std::nullopt;
    }
    auto key = treecrypt::MasterKey::generate();
    if (!treecrypt::saveKeyFile(*source.key_file, key, error)) return std::nullopt;
    std::cout << "created key file: " << treecrypt::pathToUtf8(*source.key_file) << "\n";
    return key;
}

fs::path defaultDestination(const fs::path& source) {
    fs::path result = source;
    result += ".treecrypt";
    return result;
}

void printWarnings(const std::vector<std::string>& warnings) {
    for (const auto& warning : warnings) std::cerr << "warning: " << warning << "\n";
}

void preflightInPlaceSource(const fs::path& source) {
    std::error_code ec;
    fs::recursive_directory_iterator it(source, ec);
    if (ec) {
        throw UsageError("cannot read source directory: " + treecrypt::pathToUtf8(source));
    }
    const fs::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            throw UsageError("cannot read source tree: " + treecrypt::pathToUtf8(it->path()));
        }
        std::error_code status_ec;
        const fs::file_status status = it->symlink_status(status_ec);
        if (status_ec) {
            throw UsageError("cannot stat source entry: " + treecrypt::pathToUtf8(it->path()));
        }
        if (fs::is_symlink(status)) {
            throw UsageError(
                "in-place encryption refused before creating metadata: source contains a symlink: " +
                treecrypt::pathToUtf8(it->path()));
        }
        if (!fs::is_directory(status) && !fs::is_regular_file(status)) {
            throw UsageError(
                "in-place encryption refused before creating metadata: source contains a special file: " +
                treecrypt::pathToUtf8(it->path()));
        }
    }
}

void preflightEncryptPaths(const fs::path& source, const fs::path& destination, bool in_place) {
    std::error_code ec;
    if (!fs::is_directory(source, ec)) {
        throw UsageError("source directory not found: " + treecrypt::pathToUtf8(source));
    }
    if (in_place) {
        if (source != destination) {
            throw UsageError("in-place encryption requires destination == source");
        }
        if (fs::exists(source / ".treecrypt", ec)) {
            throw UsageError(
                "source contains the reserved .treecrypt directory; move or rename it before encryption");
        }
        preflightInPlaceSource(source);
        return;
    }
    if (fs::exists(source / ".treecrypt", ec)) {
        throw UsageError(
            "source contains the reserved .treecrypt directory; move or rename it before encryption");
    }
    if (source == destination) throw UsageError("source and destination are the same");
    if (treecrypt::util::pathIsWithin(destination, source)) {
        throw UsageError("destination must not be inside the source tree");
    }
    if (treecrypt::util::pathIsWithin(source, destination)) {
        throw UsageError("source must not be inside the destination tree");
    }
}

void printProgress(const treecrypt::Progress& progress, bool quiet, bool verbose) {
    if (quiet) return;
    if (!verbose && progress.phase != treecrypt::Phase::Finished &&
        progress.phase != treecrypt::Phase::PartReady) {
        return;
    }
    const char* phase = "working";
    switch (progress.phase) {
        case treecrypt::Phase::Scanning: phase = "scanning"; break;
        case treecrypt::Phase::Hashing: phase = "hashing"; break;
        case treecrypt::Phase::Archiving: phase = "archiving"; break;
        case treecrypt::Phase::WritingDatabase: phase = "database"; break;
        case treecrypt::Phase::PartReady: phase = "part-ready"; break;
        case treecrypt::Phase::Decrypting: phase = "decrypting"; break;
        case treecrypt::Phase::Verifying: phase = "verifying"; break;
        case treecrypt::Phase::Finished: phase = "finished"; break;
    }
    std::cerr << phase;
    if (!progress.current.empty()) std::cerr << " " << progress.current;
    if (progress.files_total) {
        std::cerr << " [" << progress.files_done << "/" << progress.files_total << "]";
    }
    std::cerr << "\n";
}

class Uploader {
public:
    Uploader(
        std::string command,
        int jobs,
        fs::path root,
        fs::path db,
        bool required,
        bool quiet)
        : command_(std::move(command)),
          jobs_(std::max(1, std::min(jobs, 16))),
          root_(std::move(root)),
          db_(std::move(db)),
          required_(required),
          quiet_(quiet) {
        if (command_.empty()) return;
        for (int i = 0; i < jobs_; ++i) workers_.emplace_back([this]() { worker(); });
    }

    ~Uploader() { finish(); }

    void enqueue(const PartInfo& part) {
        if (command_.empty()) return;
        std::unique_lock<std::mutex> lock(mutex_);
        space_.wait(lock, [this]() { return jobs_in_flight_ < static_cast<size_t>(jobs_); });
        ++jobs_in_flight_;
        queue_.push_back(part);
        work_.notify_one();
    }

    int finish() {
        if (command_.empty() || finished_) return failures_;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
        }
        work_.notify_all();
        for (auto& thread : workers_) {
            if (thread.joinable()) thread.join();
        }
        finished_ = true;
        if (failures_ > 0) {
            std::cerr << "warning: " << failures_ << " upload command(s) failed\n";
        }
        return failures_;
    }

    bool required() const { return required_; }
    int failures() const { return failures_; }

private:
    std::string command_;
    int jobs_ = 1;
    fs::path root_;
    fs::path db_;
    bool required_ = false;
    bool finished_ = false;
    bool quiet_ = false;
    std::mutex mutex_;
    std::condition_variable work_;
    std::condition_variable space_;
    std::vector<std::thread> workers_;
    std::vector<PartInfo> queue_;
    size_t jobs_in_flight_ = 0;
    bool stopping_ = false;
    int failures_ = 0;

    std::string renderCommand(const PartInfo& part) const {
        std::string command = command_;
        const std::string marker = "{manifest}";
        const std::string path = treecrypt::pathToUtf8(part.manifest);
        size_t pos = 0;
        while ((pos = command.find(marker, pos)) != std::string::npos) {
#ifdef _WIN32
            std::string quoted = "\"" + path + "\"";
#else
            std::string quoted = treecrypt::util::shellQuotePosix(path);
#endif
            command.replace(pos, marker.size(), quoted);
            pos += quoted.size();
        }
        return command;
    }

    void worker() {
        while (true) {
            PartInfo part;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                work_.wait(lock, [this]() { return stopping_ || !queue_.empty(); });
                if (queue_.empty()) {
                    if (stopping_) return;
                    continue;
                }
                part = std::move(queue_.front());
                queue_.erase(queue_.begin());
            }
            const std::string command = renderCommand(part);
            std::vector<std::pair<std::string, std::string>> env = {
                {"TREECRYPT_MANIFEST", treecrypt::pathToUtf8(part.manifest)},
                {"TREECRYPT_PART", std::to_string(part.seq)},
                {"TREECRYPT_ROOT", treecrypt::pathToUtf8(root_)},
                {"TREECRYPT_DB", treecrypt::pathToUtf8(db_)}};
            auto result = treecrypt::util::runShellCommand(command, root_, env, 0, 256 * 1024);
            if (!result.started || result.exit_code != 0) {
                std::lock_guard<std::mutex> lock(mutex_);
                ++failures_;
                std::cerr << "upload part " << part.seq << " failed";
                if (result.started) std::cerr << " (exit " << result.exit_code << ")";
                std::cerr << "\n";
                if (!result.output.empty()) std::cerr << result.output << "\n";
            } else if (!quiet_) {
                std::cerr << "upload part " << part.seq << " complete\n";
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                --jobs_in_flight_;
            }
            space_.notify_one();
        }
    }

};

EncryptOptions makeEncryptOptions(const Options& options) {
    EncryptOptions result;
    if (options.flag("in-place") || options.value("mode") == "in-place") {
        result.mode = EncryptMode::InPlace;
    } else if (!options.value("mode").empty() && options.value("mode") != "copy") {
        throw UsageError("--mode must be copy or in-place");
    }
    if (!options.value("solo-size").empty()) {
        result.solo_threshold = parseSize(options.value("solo-size"), "--solo-size");
    }
    if (!options.value("group-size").empty()) {
        result.group_limit = parseSize(options.value("group-size"), "--group-size");
    }
    if (!options.value("part-size").empty()) {
        result.part_max_bytes = parseSize(options.value("part-size"), "--part-size");
    }
    if (!options.value("sidecar-max").empty()) {
        result.sidecar_max_bytes = parseSize(options.value("sidecar-max"), "--sidecar-max");
    }
    if (options.flag("no-sidecar")) result.sidecar_max_bytes = 0;
    if (!options.value("compression").empty()) {
        result.compression_level = parseInt(options.value("compression"), "--compression", 0, 9);
    }
    if (!options.value("threads").empty()) {
        result.threads = parseInt(options.value("threads"), "--threads", 0, 1024);
    }
    if (!options.value("settle-seconds").empty()) {
        result.settle_seconds = parseInt(options.value("settle-seconds"), "--settle-seconds", 0, 86400);
    }
    result.verify_archives = !options.flag("no-verify");
    result.incremental = options.flag("incremental");
    result.overwrite_output = options.flag("overwrite");
    result.shred_source = options.flag("shred");
    result.seven_zip = options.value("7z");
    return result;
}

treecrypt::DecryptOptions makeDecryptOptions(const Options& options) {
    treecrypt::DecryptOptions result;
    result.verify = !options.flag("no-verify");
    result.use_sidecar = !options.flag("no-sidecar");
    result.overwrite = options.flag("overwrite");
    result.restore_times = !options.flag("no-restore-times");
    result.seven_zip = options.value("7z");
    return result;
}

int finishUploads(Uploader& uploader, bool required) {
    const int failures = uploader.finish();
    if (required && failures > 0) return 4;
    return 0;
}

int cmdEncrypt(const Options& options) {
    bool in_place = options.flag("in-place") || options.value("mode") == "in-place";
    if (options.positional.empty()) throw UsageError("encrypt requires a source directory");
    if (options.positional.size() > 2) throw UsageError("too many arguments to encrypt");
    fs::path source = treecrypt::pathFromUtf8(options.positional[0]);
    fs::path destination;
    if (in_place) {
        if (options.positional.size() > 1 &&
            treecrypt::util::weaklyCanonical(treecrypt::pathFromUtf8(options.positional[1])) !=
                treecrypt::util::weaklyCanonical(source)) {
            throw UsageError("--in-place does not take a different destination");
        }
        destination = source;
    } else if (options.positional.size() >= 2) {
        destination = treecrypt::pathFromUtf8(options.positional[1]);
    } else {
        destination = defaultDestination(source);
    }
    source = treecrypt::util::weaklyCanonical(source);
    destination = treecrypt::util::weaklyCanonical(destination);
    if (in_place) source = destination;
    preflightEncryptPaths(source, destination, in_place);

    const VaultKey key = selectKey(options, true);
    if (key.key_file) ensureKeyPathOutsideTree(*key.key_file, source, destination);
    const fs::path db_path = treecrypt::conventionalDatabasePath(destination);
    std::error_code ec;
    const bool db_exists = fs::is_regular_file(db_path, ec);
    if (db_exists && !options.flag("incremental") && !in_place) {
        throw UsageError(
            "an existing vault was found; pass --incremental to add new/changed files, "
            "or use a fresh destination");
    }
    if (in_place && db_exists) throw UsageError("in-place encryption requires a fresh vault");
    if (!in_place && !db_exists && !options.flag("overwrite") && !options.flag("incremental") &&
        fs::is_directory(destination, ec)) {
        for (const auto& entry : fs::directory_iterator(destination, ec)) {
            if (entry.path().filename() == ".treecrypt") continue;
            throw UsageError(
                "destination is not empty: " + treecrypt::pathToUtf8(entry.path()) +
                " (use --overwrite or a fresh destination)");
        }
    }

    std::string error;
    std::unique_ptr<treecrypt::Vault> vault;
    if (key.key_file) {
        auto master = loadOrCreateKey(key, !db_exists, &error);
        if (!master) throw std::runtime_error(error);
        if (db_exists) {
            vault = treecrypt::Vault::open(db_path, &error);
            if (!vault) throw std::runtime_error(error);
            if (!vault->unlockWithKey(*master, &error)) throw std::runtime_error(error);
        } else {
            vault = treecrypt::Vault::createWithKey(db_path, *master, &error);
            if (!vault) throw std::runtime_error(error);
        }
    } else {
        const std::string pass = getPassphrase(options, !db_exists);
        if (db_exists) {
            vault = treecrypt::Vault::open(db_path, &error);
            if (!vault) throw std::runtime_error(error);
            if (!vault->unlock(pass, &error)) throw std::runtime_error(error);
        } else {
            vault = treecrypt::Vault::createWithPassphrase(
                db_path, pass, treecrypt::KdfParams{}, &error);
            if (!vault) throw std::runtime_error(error);
        }
    }
    EncryptOptions encrypt_options = makeEncryptOptions(options);
    encrypt_options.incremental = db_exists || options.flag("incremental");
    std::unique_ptr<Uploader> uploader;
    const std::string upload_command = options.value("upload-cmd");
    if (!upload_command.empty()) {
        uploader = std::make_unique<Uploader>(
            upload_command,
            options.value("upload-jobs").empty() ? 2 : parseInt(options.value("upload-jobs"), "--upload-jobs", 1, 16),
            destination, db_path, options.flag("upload-required"), options.flag("quiet"));
    }
    auto part_callback = [&](const PartInfo& part) {
        if (!options.flag("quiet")) {
            std::cout << "part " << part.seq << " ready: " << treecrypt::pathToUtf8(part.manifest)
                      << " (" << treecrypt::formatBytes(part.archive_bytes) << ")\n";
        }
        if (uploader) uploader->enqueue(part);
    };
    auto progress = [&](const treecrypt::Progress& p) {
        printProgress(p, options.flag("quiet"), options.flag("verbose"));
        return true;
    };
    auto result = treecrypt::encryptTree(
        *vault, source, destination, encrypt_options, progress, part_callback, &error);
    printWarnings(result.warnings);
    if (uploader) {
        const int upload_status = finishUploads(*uploader, options.flag("upload-required"));
        if (upload_status != 0) return upload_status;
    }
    if (!result.ok) {
        std::cerr << "error: " << (result.error.empty() ? error : result.error) << "\n";
        return 1;
    }
    std::cout << "encrypted " << result.files << " files in " << result.archives << " archives"
              << " (" << treecrypt::formatBytes(result.source_bytes) << " -> "
              << treecrypt::formatBytes(result.archive_bytes) << ")\n";
    std::cout << "vault: " << treecrypt::pathToUtf8(db_path) << "\n";
    return 0;
}

int openAndUnlockForRead(
    const Options& options,
    const fs::path& argument,
    std::unique_ptr<treecrypt::Vault>* vault_out,
    fs::path* root_out) {
    auto db = treecrypt::databasePathForRoot(argument);
    if (!db) throw UsageError("no treecrypt vault found at " + treecrypt::pathToUtf8(argument));
    std::string error;
    auto vault = treecrypt::Vault::open(*db, &error);
    if (!vault) throw std::runtime_error(error);
    const VaultKey key = selectKey(options, false);
    if (key.key_file) {
        auto master = loadOrCreateKey(key, false, &error);
        if (!master) throw std::runtime_error(error);
        if (!vault->unlockWithKey(*master, &error)) throw std::runtime_error(error);
    } else {
        const std::string pass = getPassphrase(options, false);
        if (!vault->unlock(pass, &error)) throw std::runtime_error(error);
    }
    *vault_out = std::move(vault);
    *root_out = (*vault_out)->encryptedRoot();
    return 0;
}

int cmdDecrypt(const Options& options) {
    if (options.positional.empty()) throw UsageError("decrypt requires a vault or encrypted directory");
    if (options.positional.size() > 2) throw UsageError("too many arguments to decrypt");
    const fs::path vault_arg = treecrypt::pathFromUtf8(options.positional[0]);
    std::unique_ptr<treecrypt::Vault> vault;
    fs::path root;
    openAndUnlockForRead(options, vault_arg, &vault, &root);
    fs::path output = options.positional.size() > 1
                          ? treecrypt::pathFromUtf8(options.positional[1])
                          : fs::path(root.string() + ".decrypted");
    if (!options.value("output").empty()) output = treecrypt::pathFromUtf8(options.value("output"));

    const auto decrypt_options = makeDecryptOptions(options);
    std::vector<std::string> paths = options.all("path");
    const std::string search = options.value("search");
    if (!search.empty()) {
        for (const auto& file : vault->searchFiles(search, 0)) paths.push_back(file.rel_path);
        if (paths.empty()) {
            std::cerr << "no files match: " << search << "\n";
            return 1;
        }
    }
    auto progress = [&](const treecrypt::Progress& p) {
        printProgress(p, options.flag("quiet"), options.flag("verbose"));
        return true;
    };
    std::string error;
    treecrypt::DecryptResult result;
    if (paths.empty()) {
        result = treecrypt::decryptAll(*vault, output, decrypt_options, progress, &error);
    } else {
        result = treecrypt::decryptPaths(*vault, paths, output, decrypt_options, progress, &error);
    }
    printWarnings(result.warnings);
    for (const auto& failure : result.failures) std::cerr << "failure: " << failure << "\n";
    if (!result.ok) {
        std::cerr << "error: " << (result.error.empty() ? error : result.error) << "\n";
        return 1;
    }
    std::cout << "decrypted " << result.files << " files (" << treecrypt::formatBytes(result.bytes)
              << ") to " << treecrypt::pathToUtf8(output) << "\n";
    return 0;
}

std::string fileJson(const treecrypt::FileInfo& file) {
    std::ostringstream out;
    out << "{\"path\":\"" << treecrypt::util::jsonEscape(file.rel_path) << "\",\"size\":" << file.size
        << ",\"mtime_ns\":" << file.mtime_ns << ",\"archive\":\""
        << treecrypt::util::jsonEscape(file.archive_rel_path) << "\",\"sidecar\":\""
        << treecrypt::util::jsonEscape(file.sidecar_rel_path) << "\",\"part\":" << file.part << "}";
    return out.str();
}

void printTreeNode(const treecrypt::DirNode& node, const std::string& indent, bool json) {
    if (json) return;
    if (!node.info.rel_path.empty()) {
        std::cout << indent << node.info.name << "/\n";
    }
    const std::string child_indent = node.info.rel_path.empty() ? indent : indent + "  ";
    for (const auto& file : node.files) {
        std::cout << child_indent << file.name << "  " << treecrypt::formatBytes(file.size)
                  << "  [part " << file.part << "]\n";
    }
    for (const auto& child : node.children) printTreeNode(child, child_indent, json);
}

int cmdList(const Options& options) {
    if (options.positional.empty()) throw UsageError("list requires a vault or encrypted directory");
    std::unique_ptr<treecrypt::Vault> vault;
    fs::path root;
    openAndUnlockForRead(options, treecrypt::pathFromUtf8(options.positional[0]), &vault, &root);
    const std::string search = options.value("search");
    if (!search.empty()) {
        auto files = vault->searchFiles(search, 0);
        if (options.flag("json")) {
            std::cout << "[";
            for (size_t i = 0; i < files.size(); ++i) {
                if (i) std::cout << ",";
                std::cout << fileJson(files[i]);
            }
            std::cout << "]\n";
        } else {
            for (const auto& file : files) {
                std::cout << file.rel_path << "  " << treecrypt::formatBytes(file.size)
                          << "  [part " << file.part << "]\n";
            }
        }
        return 0;
    }
    if (options.flag("json")) {
        std::cout << "[";
        auto files = vault->listFiles();
        for (size_t i = 0; i < files.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << fileJson(files[i]);
        }
        std::cout << "]\n";
        return 0;
    }
    auto tree = vault->tree();
    std::cout << "vault: " << treecrypt::pathToUtf8(vault->dbPath()) << "\n";
    printTreeNode(tree, "", false);
    return 0;
}

int cmdInfo(const Options& options) {
    if (options.positional.empty()) throw UsageError("info requires a vault or encrypted directory");
    std::unique_ptr<treecrypt::Vault> vault;
    fs::path root;
    openAndUnlockForRead(options, treecrypt::pathFromUtf8(options.positional[0]), &vault, &root);
    const auto parts = vault->listParts();
    if (options.flag("json")) {
        std::cout << "{"
                  << "\"vault\":\"" << treecrypt::util::jsonEscape(treecrypt::pathToUtf8(vault->dbPath()))
                  << "\",\"root\":\"" << treecrypt::util::jsonEscape(treecrypt::pathToUtf8(root))
                  << "\",\"files\":" << vault->fileCount() << ",\"archives\":" << vault->archiveCount()
                  << ",\"encrypted_bytes\":" << vault->encryptedBytes() << ",\"parts\":[";
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << "{\"seq\":" << parts[i].seq << ",\"status\":\""
                      << treecrypt::util::jsonEscape(parts[i].status) << "\",\"archive_bytes\":"
                      << parts[i].archive_bytes << ",\"source_bytes\":" << parts[i].source_bytes
                      << ",\"archive_count\":" << parts[i].archive_count << ",\"manifest\":\""
                      << treecrypt::util::jsonEscape(treecrypt::pathToUtf8(parts[i].manifest)) << "\"}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "vault:           " << treecrypt::pathToUtf8(vault->dbPath()) << "\n";
    std::cout << "encrypted root:  " << treecrypt::pathToUtf8(root) << "\n";
    std::cout << "key mode:        " << treecrypt::keyModeName(vault->keyMode()) << "\n";
    std::cout << "files:           " << vault->fileCount() << "\n";
    std::cout << "archives:        " << vault->archiveCount() << "\n";
    std::cout << "encrypted bytes: " << treecrypt::formatBytes(vault->encryptedBytes()) << "\n";
    std::cout << "parts:           " << parts.size() << "\n";
    for (const auto& part : parts) {
        std::cout << "  part " << part.seq << "  " << part.status << "  "
                  << treecrypt::formatBytes(part.archive_bytes) << "  "
                  << treecrypt::pathToUtf8(part.manifest) << "\n";
    }
    return 0;
}

int cmdVerify(const Options& options) {
    if (options.positional.empty()) throw UsageError("verify requires a vault or encrypted directory");
    std::unique_ptr<treecrypt::Vault> vault;
    fs::path root;
    openAndUnlockForRead(options, treecrypt::pathFromUtf8(options.positional[0]), &vault, &root);
    if (!options.value("7z").empty()) {
#ifdef _WIN32
        _putenv_s("TREECRYPT_7Z", options.value("7z").c_str());
#else
        setenv("TREECRYPT_7Z", options.value("7z").c_str(), 1);
#endif
    }
    auto progress = [&](const treecrypt::Progress& p) {
        printProgress(p, options.flag("quiet"), options.flag("verbose"));
        return true;
    };
    std::string error;
    auto result = treecrypt::verifyAll(*vault, progress, &error);
    if (options.flag("json")) {
        std::cout << "{\"ok\":" << (result.ok ? "true" : "false") << ",\"checked\":"
                  << result.checked << ",\"failed\":" << result.failed << ",\"errors\":[";
        for (size_t i = 0; i < result.errors.size(); ++i) {
            if (i) std::cout << ",";
            std::cout << "\"" << treecrypt::util::jsonEscape(result.errors[i]) << "\"";
        }
        std::cout << "]}\n";
    } else {
        for (const auto& failure : result.errors) std::cerr << "failure: " << failure << "\n";
        std::cout << "verified " << result.checked << " archive(s), " << result.failed << " failure(s)\n";
    }
    if (!result.ok) {
        if (!error.empty()) std::cerr << "error: " << error << "\n";
        return 1;
    }
    return 0;
}

int cmdKeygen(const Options& options) {
    if (options.positional.size() != 1) throw UsageError("keygen requires a key file path");
    const fs::path path = treecrypt::pathFromUtf8(options.positional[0]);
    std::error_code ec;
    if (fs::exists(path, ec) && !options.flag("force")) {
        throw UsageError("key file already exists (use --force to overwrite): " + treecrypt::pathToUtf8(path));
    }
    auto key = treecrypt::MasterKey::generate();
    std::string error;
    if (!treecrypt::saveKeyFile(path, key, &error)) throw std::runtime_error(error);
    std::cout << "created " << treecrypt::pathToUtf8(path) << "\n";
    std::cout << "Keep this file separate from encrypted data. Losing it loses access.\n";
    return 0;
}

std::atomic<bool> g_stop{false};
void signalHandler(int) { g_stop = true; }

int cmdWatch(const Options& options) {
    if (options.flag("in-place") || options.value("mode") == "in-place") {
        throw UsageError("watch mode is copy-only");
    }
    if (options.positional.size() != 2) throw UsageError("watch requires <source-dir> <encrypted-dir>");
    fs::path source = treecrypt::util::weaklyCanonical(treecrypt::pathFromUtf8(options.positional[0]));
    fs::path destination = treecrypt::util::weaklyCanonical(treecrypt::pathFromUtf8(options.positional[1]));
    preflightEncryptPaths(source, destination, false);
    const VaultKey key = selectKey(options, true);
    if (key.key_file) ensureKeyPathOutsideTree(*key.key_file, source, destination);
    const fs::path db_path = treecrypt::conventionalDatabasePath(destination);
    const int interval = options.value("interval").empty()
                             ? 10
                             : parseInt(options.value("interval"), "--interval", 1, 86400);
    const bool once = options.flag("once");

    EncryptOptions encrypt_options = makeEncryptOptions(options);
    if (encrypt_options.settle_seconds == 0) encrypt_options.settle_seconds = 2;
    std::error_code ec;
    bool db_exists = fs::is_regular_file(db_path, ec);
    std::string error;
    std::unique_ptr<treecrypt::Vault> vault;
    // Key material is loaded once and used to create/unlock the vault.
    if (key.key_file) {
        auto master = loadOrCreateKey(key, !db_exists, &error);
        if (!master) throw std::runtime_error(error);
        if (db_exists) {
            vault = treecrypt::Vault::open(db_path, &error);
            if (!vault) throw std::runtime_error(error);
            if (!vault->unlockWithKey(*master, &error)) throw std::runtime_error(error);
        } else {
            vault = treecrypt::Vault::createWithKey(db_path, *master, &error);
            if (!vault) throw std::runtime_error(error);
        }
    } else {
        const std::string pass = getPassphrase(options, !db_exists);
        if (db_exists) {
            vault = treecrypt::Vault::open(db_path, &error);
            if (!vault) throw std::runtime_error(error);
            if (!vault->unlock(pass, &error)) throw std::runtime_error(error);
        } else {
            vault = treecrypt::Vault::createWithPassphrase(
                db_path, pass, treecrypt::KdfParams{}, &error);
            if (!vault) throw std::runtime_error(error);
        }
    }

    std::unique_ptr<Uploader> uploader;
    const std::string upload_command = options.value("upload-cmd");
    if (!upload_command.empty()) {
        uploader = std::make_unique<Uploader>(
            upload_command,
            options.value("upload-jobs").empty() ? 2 : parseInt(options.value("upload-jobs"), "--upload-jobs", 1, 16),
            destination, db_path, options.flag("upload-required"), options.flag("quiet"));
    }
    auto part_callback = [&](const PartInfo& part) {
        if (!options.flag("quiet")) {
            std::cout << "part " << part.seq << " ready: " << treecrypt::pathToUtf8(part.manifest)
                      << "\n";
        }
        if (uploader) uploader->enqueue(part);
    };
    auto progress = [&](const treecrypt::Progress& p) {
        printProgress(p, options.flag("quiet"), options.flag("verbose"));
        return !g_stop.load();
    };

#ifndef _WIN32
    struct sigaction sa {};
    sa.sa_handler = signalHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
#else
    std::signal(SIGINT, signalHandler);
#endif

    bool first = true;
    while (!g_stop.load()) {
        EncryptOptions cycle_options = encrypt_options;
        cycle_options.incremental = !first || db_exists;
        // The initial cycle captures the existing tree; settling applies to
        // subsequent changes so a file being written is picked up next round.
        cycle_options.settle_seconds = first ? 0 : encrypt_options.settle_seconds;
        auto result = treecrypt::encryptTree(
            *vault, source, destination, cycle_options, progress, part_callback, &error);
        printWarnings(result.warnings);
        if (!result.ok) {
            std::cerr << "watch cycle failed: "
                      << (result.error.empty() ? error : result.error) << "\n";
            if (first) {
                if (uploader) uploader->finish();
                return 1;
            }
        } else if (result.files > 0 || options.flag("verbose")) {
            std::cout << "watch: " << result.files << " new file(s), " << result.archives
                      << " archive(s)\n";
        }
        first = false;
        db_exists = true;
        if (once) break;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(interval);
        while (!g_stop.load() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    if (uploader) {
        const int upload_status = finishUploads(*uploader, options.flag("upload-required"));
        if (upload_status != 0) return upload_status;
    }
    return 0;
}

int cmdGui(const Options& options) {
#ifdef _WIN32
    (void)options;
    std::cerr << "TreeCrypt is headless/encrypt-only on Windows; the lookup GUI is Linux-only.\n";
    return 1;
#else
    std::vector<std::string> args = {"treecrypt-gui"};
    const std::string keyfile = options.value("keyfile");
    if (!keyfile.empty()) {
        args.push_back("--keyfile");
        args.push_back(keyfile);
    }
    const std::string passfile = options.value("passphrase-file");
    if (!passfile.empty()) {
        args.push_back("--passphrase-file");
        args.push_back(passfile);
    }
    for (const auto& positional : options.positional) args.push_back(positional);
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);

    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        const fs::path sibling = self.parent_path() / "treecrypt-gui";
        if (fs::is_regular_file(sibling, ec)) {
            execv(sibling.c_str(), argv.data());
        }
    }
    execvp("treecrypt-gui", argv.data());
    throw std::runtime_error(
        "cannot launch treecrypt-gui (install it next to treecrypt or on PATH): " +
        std::string(std::strerror(errno)));
#endif
}

} // namespace

int main(int argc, char** argv) {
    try {
#ifdef _WIN32
        std::signal(SIGINT, signalHandler);
#endif
        Options options = parseArguments(argc, argv);
        if (options.flag("version")) {
            std::cout << "treecrypt " << treecrypt::versionString() << "\n";
            return 0;
        }
        if (options.flag("help") || options.command == "help" || options.command == "--help" ||
            options.command == "-h") {
            printUsage(std::cout);
            return 0;
        }
        if (options.command == "encrypt") return cmdEncrypt(options);
        if (options.command == "decrypt") return cmdDecrypt(options);
        if (options.command == "list") return cmdList(options);
        if (options.command == "info") return cmdInfo(options);
        if (options.command == "verify") return cmdVerify(options);
        if (options.command == "watch") return cmdWatch(options);
        if (options.command == "keygen") return cmdKeygen(options);
        if (options.command == "gui") return cmdGui(options);
        throw UsageError("unknown command: " + options.command);
    } catch (const UsageError& ex) {
        std::cerr << "usage error: " << ex.what() << "\n";
        std::cerr << "Try 'treecrypt --help' for more information.\n";
        return kExitUsage;
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
}
