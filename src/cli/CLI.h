#pragma once
#include "config/Config.h"
#include "core/Result.h"
#include <string>
#include <optional>
#include <filesystem>
#include <cstdint>

struct CLIOptions {
    // Largest members first: clang-tidy rejects the padding otherwise.
    std::optional<std::filesystem::path> configPath;
    std::string runId;
    std::string inspectFormat = "table";
    std::string inspectChange; // empty: all findings of the run
    std::string failOn; // empty: findings do not affect the exit code
    std::string keyFormat = "base64";
    std::string verifyRunId;
    std::string closeActor;
    std::string closeReason;
    std::optional<std::string> acceptUntil;
    int inspectLimit = 100; // NOLINT(readability-magic-numbers): default page size
    int inspectOffset = 0;
    int runsLimit = 20; // NOLINT(readability-magic-numbers): default page size
    int keyBits = 256; // NOLINT(readability-magic-numbers): HMAC-SHA256 default key size
    int findingId = 0;
    enum class Command : std::uint8_t { Reconcile, Inspect, Config, Keygen, Verify, Close, Accept, Runs } command = Command::Reconcile;
    bool dryRun = false;
    bool allowEmptyTarget = false;
    bool allowLocalFallback = false;
    bool validateOnly = false;
    bool withdraw = false;
};

Result<CLIOptions> parseCLI(int argc, char* argv[]);
int runReconcile(const CLIOptions& opts);
int runInspect(const CLIOptions& opts);
int runConfig(const CLIOptions& opts);
int runKeygen(const CLIOptions& opts);
int runVerify(const CLIOptions& opts);
int runClose(const CLIOptions& opts);
int runAccept(const CLIOptions& opts);
int runRuns(const CLIOptions& opts);
