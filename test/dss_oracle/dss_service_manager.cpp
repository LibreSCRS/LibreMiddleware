// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "dss_oracle/dss_service_manager.h"
#include "dss_oracle/dss_http.h"

#include <LibreSCRS_internal/Hex.h>
#include <json.hpp>
#include <openssl/evp.h>

#include <array>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace libresign {

namespace {

// Enough to judge a signature carrying a national CRL. The JVM's own default is
// a quarter of the memory, and it uses it.
constexpr const char* kHeap = "-Xmx2g";

bool isJavaAvailable(const std::string& javaPath)
{
    // Absolute or relative path with directory separator
    if (javaPath.find('/') != std::string::npos)
        return access(javaPath.c_str(), X_OK) == 0;

    // Bare command name — search PATH
    const char* pathEnv = std::getenv("PATH");
    if (!pathEnv)
        return false;

    std::string_view path(pathEnv);
    size_t start = 0;
    while (start <= path.size()) {
        auto end = path.find(':', start);
        if (end == std::string_view::npos)
            end = path.size();
        auto dir = path.substr(start, end - start);
        auto candidate = (fs::path(dir) / javaPath).string();
        if (!dir.empty() && access(candidate.c_str(), X_OK) == 0)
            return true;
        start = end + 1;
    }
    return false;
}

fs::path platformCacheDir()
{
#ifdef __APPLE__
    const char* home = std::getenv("HOME");
    if (home)
        return fs::path(home) / "Library" / "Caches" / "LibreSCRS" / "dss";
#else
    const char* xdgCache = std::getenv("XDG_CACHE_HOME");
    if (xdgCache)
        return fs::path(xdgCache) / "librescrs" / "dss";
    const char* home = std::getenv("HOME");
    if (home)
        return fs::path(home) / ".cache" / "librescrs" / "dss";
#endif
    std::cerr << "libresign: HOME not set, CDS cache disabled" << std::endl;
    return {};
}

/// SHA-256 of a file in lowercase hex; empty when it cannot be read.
std::string sha256File(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!in || !ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        return {};
    std::vector<char> chunk(1 << 16);
    while (in.read(chunk.data(), static_cast<std::streamsize>(chunk.size())), in.gcount() > 0)
        EVP_DigestUpdate(ctx.get(), chunk.data(), static_cast<size_t>(in.gcount()));
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (in.bad() || EVP_DigestFinal_ex(ctx.get(), digest.data(), &length) != 1)
        return {};
    return LibreSCRS::Internal::hexEncode({digest.data(), length}, /*lowercase=*/true);
}

/// Close inherited file descriptors and redirect stdout/stderr to a log file.
/// Must be called immediately after fork() in the child process.
static void prepareChildProcess(const std::string& logPath, int openFlags = O_TRUNC)
{
    // Restrict file creation mode so that the Unix socket created by the
    // Java service (and any other files it creates) is owner-only (0600).
    // This matters on Linux when we fall back to /tmp/librescrs-dss-<uid>-<pid>-<n>.sock
    // where /tmp is world-writable and default permissions would let other
    // local users connect.
    umask(0077);

    // Close inherited file descriptors (X11, dbus, PC/SC, etc.)
    long maxFd = sysconf(_SC_OPEN_MAX);
    if (maxFd < 0 || maxFd > 4096)
        maxFd = 4096;
    for (int fd = 3; fd < maxFd; ++fd)
        close(fd);

    // Redirect stdout/stderr to log file.
    // Mode 0600: log contains Java stack traces and DSS verbose output
    // which may leak path/cert info — restrict to owner.
    int logFd = open(logPath.c_str(), O_WRONLY | O_CREAT | openFlags, 0600);
    if (logFd < 0)
        logFd = open("/dev/null", O_WRONLY);
    if (logFd >= 0) {
        dup2(logFd, STDOUT_FILENO);
        dup2(logFd, STDERR_FILENO);
        close(logFd);
    }
}

} // namespace

DSSServiceManager::DSSServiceManager(Config config) : config(std::move(config)) {}

DSSServiceManager::~DSSServiceManager()
{
    stop();
}

DSSServiceManager::StartResult DSSServiceManager::ensureRunning()
{
    std::lock_guard lock(mutex);

    if (socketPath.empty()) {
        // One service per manager: the socket name carries the pid and the
        // manager's number in this process. Test processes run side by side
        // (ctest -j), and a service shared through one well-known path was
        // stopped, or had its socket unlinked, by whichever process or
        // manager finished first while another was still validating through
        // it. Share a service by sharing its manager.
        static std::atomic<unsigned> managersInProcess{0};
        const std::string pidPart = std::to_string(getpid()) + "-" + std::to_string(managersInProcess++);
#ifdef __APPLE__
        // macOS: $TMPDIR is already per-user (/var/folders/.../T/), no uid needed.
        // Keep path short for 104-byte sun_path limit.
        socketPath = (fs::temp_directory_path() / ("librescrs-dss-" + pidPart + ".sock")).string();
#else
        // Linux: prefer $XDG_RUNTIME_DIR, fall back to /tmp with a uid prefix.
        const char* xdgRuntime = std::getenv("XDG_RUNTIME_DIR");
        if (xdgRuntime && fs::exists(xdgRuntime))
            socketPath = (fs::path(xdgRuntime) / ("librescrs-dss-" + pidPart + ".sock")).string();
        else
            socketPath =
                (fs::temp_directory_path() / ("librescrs-dss-" + std::to_string(getuid()) + "-" + pidPart + ".sock"))
                    .string();
#endif
    }

    // The service this manager already started.
    if (isHealthy())
        return {baseUrl(), {}};

    if (!isJavaAvailable(config.javaPath))
        return {{}, "Java runtime not found. Please install Java 17 or later."};

    if (!fs::exists(config.jarPath))
        return {{}, "DSS service JAR not found: " + config.jarPath};

    // Remove stale socket file if it exists
    fs::remove(socketPath);

    std::string socketArg = "--server.socket-path=" + socketPath;

    // Resolve log file path next to the socket
    if (logPath.empty()) {
        auto socketDir = fs::path(socketPath).parent_path();
        logPath = (socketDir / "librescrs-dss.log").string();
    }

    // Try CDS-accelerated startup, fall back to plain JAR
    auto cds = prepareCds();

    pid = fork();
    if (pid == 0) {
        prepareChildProcess(logPath);

        if (!cds.archiveFile.empty()) {
            std::string archiveArg = "-XX:SharedArchiveFile=" + cds.archiveFile;
            execlp(config.javaPath.c_str(), "java", kHeap, "--enable-native-access=ALL-UNNAMED", archiveArg.c_str(),
                   "-jar", cds.appJar.c_str(), socketArg.c_str(), nullptr);
        }
        // Fallback: plain JAR (also reached if execlp above fails)
        execlp(config.javaPath.c_str(), "java", kHeap, "--enable-native-access=ALL-UNNAMED", "-jar",
               config.jarPath.c_str(), socketArg.c_str(), nullptr);
        _exit(1);
    }

    if (pid < 0)
        return {{}, "Failed to start DSS service process"};

    if (!waitForHealth(config.startupTimeout)) {
        stop();
        return {{}, "DSS service failed to start within " + std::to_string(config.startupTimeout.count()) + " seconds"};
    }

    if (auto why = staleAgainstSources(); !why.empty()) {
        stop();
        return {{}, std::move(why), true};
    }

    return {baseUrl(), {}};
}

std::string DSSServiceManager::staleAgainstSources() const
{
    // <project>/target/<archive>.jar
    const auto project = fs::absolute(config.jarPath).parent_path().parent_path();
    if (!fs::exists(project / "pom.xml"))
        return {};

    std::map<std::string, std::string> expected{{"pom.xml", sha256File(project / "pom.xml")}};
    for (const auto& entry : fs::recursive_directory_iterator(project / "src" / "main")) {
        if (entry.is_regular_file())
            expected[fs::relative(entry.path(), project).generic_string()] = sha256File(entry.path());
    }

    std::map<std::string, std::string> built;
    const auto health = nlohmann::json::parse(dss_http::get(socketPath, baseUrl() + "/health", 10).body, nullptr,
                                              /*allow_exceptions=*/false);
    if (health.is_object() && health.contains("sources"))
        built = health["sources"].get<std::map<std::string, std::string>>();

    std::string differing;
    for (const auto& [path, digest] : expected) {
        if (const auto it = built.find(path); it == built.end() || it->second != digest)
            differing += " " + path;
    }
    for (const auto& [path, digest] : built) {
        if (!expected.contains(path))
            differing += " " + path;
    }
    if (differing.empty())
        return {};
    return "the DSS service archive " + config.jarPath +
           " was not built from the source beside it; it differs in:" + differing +
           ". Rebuild it with: mvn -B -DskipTests -f " + (project / "pom.xml").string() + " package";
}

bool DSSServiceManager::isHealthy() const
{
    std::lock_guard lock(mutex);

    if (socketPath.empty())
        return false;

    auto resp = dss_http::get(socketPath, baseUrl() + "/health", 3);
    return resp.statusCode == 200;
}

void DSSServiceManager::stop()
{
    // Snapshot BOTH pid and socketPath under the lock, then clear them
    // atomically. Earlier revision cleared pid first, dropped the lock, and
    // re-acquired it at the end to remove socketPath — a concurrent
    // ensureRunning() inside the 5s waitpid window could then spawn a new
    // service and set a new socketPath, which we would then delete.
    pid_t localPid;
    fs::path localSocketPath;
    {
        std::lock_guard lock(mutex);
        localPid = pid;
        pid = -1;
        localSocketPath = std::move(socketPath);
        socketPath.clear();
    }

    // Wait for process outside the lock — waitpid can block for seconds
    if (localPid > 0) {
        kill(localPid, SIGTERM);

        // Wait up to 5 seconds for graceful shutdown
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        bool exited = false;
        while (std::chrono::steady_clock::now() < deadline) {
            int status;
            pid_t ret = waitpid(localPid, &status, WNOHANG);
            if (ret == localPid || ret < 0) {
                exited = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (!exited) {
            kill(localPid, SIGKILL);
            int status;
            waitpid(localPid, &status, 0);
        }
    }

    if (!localSocketPath.empty()) {
        std::error_code ec;
        fs::remove(localSocketPath, ec); // ignore errors — best-effort cleanup
    }
}

std::string DSSServiceManager::baseUrl() const
{
    std::lock_guard lock(mutex);

    if (socketPath.empty())
        return {};
    return "http://localhost";
}

// Must be called with mutex held (called from ensureRunning which holds the lock).
bool DSSServiceManager::waitForHealth(std::chrono::seconds timeout)
{
    auto deadline = std::chrono::steady_clock::now() + timeout;

    while (std::chrono::steady_clock::now() < deadline) {
        // Check if child died
        int status;
        if (waitpid(pid, &status, WNOHANG) != 0) {
            pid = -1;
            return false;
        }

        if (isHealthy())
            return true;

        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    return false;
}

bool DSSServiceManager::runProcess(const std::vector<std::string>& args, const std::string& logDir, int timeoutSeconds)
{
    pid_t child = fork();
    if (child == 0) {
        prepareChildProcess((fs::path(logDir) / "cds-setup.log").string(), O_APPEND);

        std::vector<const char*> argv;
        for (const auto& a : args)
            argv.push_back(a.c_str());
        argv.push_back(nullptr);
        execvp(argv[0], const_cast<char* const*>(argv.data()));
        _exit(1);
    }
    if (child < 0)
        return false;

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
    while (std::chrono::steady_clock::now() < deadline) {
        int status;
        pid_t ret = waitpid(child, &status, WNOHANG);
        if (ret == child)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (ret < 0)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    // Timeout — kill the child
    kill(child, SIGKILL);
    int status;
    waitpid(child, &status, 0);
    return false;
}

DSSServiceManager::CdsPaths DSSServiceManager::prepareCds()
{
    auto jarDir = fs::path(config.jarPath).parent_path();
    auto jarFilename = fs::path(config.jarPath).filename();

    // Determine CDS directory: prefer next to JAR (dev mode), fall back to cache
    fs::path cdsDir;
    if (access(jarDir.c_str(), W_OK) == 0) {
        cdsDir = jarDir / "cds";
    } else {
        cdsDir = platformCacheDir();
        if (cdsDir.empty())
            return {};
    }

    auto extractedJar = cdsDir / jarFilename; // extract preserves original name
    auto archiveFile = cdsDir / "application.jsa";
    auto stampFile = cdsDir / ".jar-sha256";
    // Log next to cds/ dir: in dev mode this is the JAR directory,
    // on read-only mounts this is the cache parent (e.g. ~/.cache/librescrs/).
    auto logDir = cdsDir.parent_path().string();

    // Acquire an advisory lock to serialize concurrent CDS preparation
    // from multiple LibreCelik instances. The lock file lives in
    // cdsDir.parent_path() so it survives the fs::remove_all(cdsDir) below.
    // Released when the file descriptor closes (RAII via close-on-scope-exit).
    std::error_code ec;
    fs::create_directories(cdsDir.parent_path(), ec);
    ec.clear();
    auto lockPath = cdsDir.parent_path() / "cds.lock";
    int lockFd = open(lockPath.c_str(), O_CREAT | O_RDWR, 0600);
    if (lockFd < 0)
        return {}; // can't lock — give up
    struct LockGuard
    {
        int fd;
        ~LockGuard()
        {
            if (fd >= 0) {
                flock(fd, LOCK_UN);
                close(fd);
            }
        }
    } lockGuard{lockFd};
    if (flock(lockFd, LOCK_EX) != 0)
        return {};

    // Check if existing CDS is up-to-date by comparing the source JAR's
    // digest: a reproducible build gives every JAR the same mtime, and an
    // extracted copy of the previous one would keep running. Done after
    // acquiring the lock — another process may have prepared CDS while we
    // were waiting.
    const auto jarDigest = sha256File(config.jarPath);
    if (jarDigest.empty())
        return {};

    bool upToDate = false;
    if (fs::exists(stampFile) && fs::exists(archiveFile) && fs::exists(extractedJar)) {
        std::ifstream stamp(stampFile);
        std::string storedDigest;
        stamp >> storedDigest;
        upToDate = storedDigest == jarDigest;
    }

    if (upToDate)
        return {extractedJar.string(), archiveFile.string()};

    // Try copying pre-built CDS from bundle (instant first launch).
    //
    // Bundled CDS integrity is NOT cryptographically verified: the only
    // check applied is the size sanity gate below (>= 1 KiB), which rejects
    // truncated, empty, or placeholder archives. Beyond that the archive is
    // trusted because it ships alongside the application binary in the same
    // package — an attacker able to substitute the bundled CDS could
    // equally substitute the binary itself, so a hash check here would not
    // extend the trust boundary.
    if (!config.bundledCdsPath.empty()) {
        auto bundledArchive = fs::path(config.bundledCdsPath) / "application.jsa";
        // Basic sanity check: refuse to consume a suspiciously small archive.
        // A real JSA is many megabytes; anything below 1 KiB is almost
        // certainly truncated, empty, or a placeholder.
        std::error_code szEc;
        auto bundledSize = fs::exists(bundledArchive) ? fs::file_size(bundledArchive, szEc) : 0;
        if (szEc)
            bundledSize = 0;
        if (fs::exists(bundledArchive) && bundledSize >= 1024) {
            fs::remove_all(cdsDir, ec);
            ec.clear();
            fs::create_directories(cdsDir, ec);
            if (!ec) {
                // Extract the JAR into the cache directory
                bool extracted = runProcess({config.javaPath, "-Djarmode=tools", "-jar", config.jarPath, "extract",
                                             "--destination", cdsDir.string()},
                                            logDir, 30);
                if (extracted && fs::exists(extractedJar)) {
                    // Copy the pre-built CDS archive
                    fs::copy(bundledArchive, archiveFile, fs::copy_options::overwrite_existing, ec);
                    if (!ec) {
                        // Write stamp
                        std::ofstream stamp(stampFile);
                        stamp << jarDigest;
                        return {extractedJar.string(), archiveFile.string()};
                    }
                }
            }
            // Copy failed — fall through to full CDS generation
            ec.clear();
        }
    }

    // Clean and recreate CDS directory
    fs::remove_all(cdsDir, ec);
    ec.clear();
    fs::create_directories(cdsDir, ec);
    if (ec)
        return {};

    // Step 1: Extract the Spring Boot fat JAR
    if (!runProcess(
            {config.javaPath, "-Djarmode=tools", "-jar", config.jarPath, "extract", "--destination", cdsDir.string()},
            logDir, 30))
        return {};

    if (!fs::exists(extractedJar))
        return {};

    // Step 2: Training run — load all classes, dump CDS archive, then exit.
    auto trainingArgs = std::vector<std::string>{config.javaPath,
                                                 "-XX:ArchiveClassesAtExit=" + archiveFile.string(),
                                                 "-Dspring.context.exit=onRefresh",
                                                 "--enable-native-access=ALL-UNNAMED",
                                                 "-jar",
                                                 extractedJar.string()};

    bool trained = runProcess(trainingArgs, logDir, 60);
    if (!trained) {
        // jlink JREs may lack a base CDS archive — generate one and retry
        runProcess({config.javaPath, "-Xshare:dump"}, logDir, 30);
        trained = runProcess(trainingArgs, logDir, 60);
    }
    if (!trained)
        return {};

    if (!fs::exists(archiveFile))
        return {};

    // Write stamp file with the source JAR's digest for staleness detection
    std::ofstream stamp(stampFile);
    stamp << jarDigest;

    return {extractedJar.string(), archiveFile.string()};
}

} // namespace libresign
