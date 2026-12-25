#pragma once
#include "config/Config.h"
#include "core/Result.h"
#include <string>
#include <optional>
#include <filesystem>
#include <cstdint>

struct CLIOptions {
    enum class Command : std::uint8_t { Reconcile, Inspect, Config, Keygen, Verify, Close, Accept, Runs } command = Command::Reconcile;
    std::optional<std::filesystem::path> configPath;
    bool dryRun = false;
    bool allowEmptyTarget = false;
    bool allowLocalFallback = false;
    std::string runId;
    std::string inspectFormat = "table";
    int inspectLimit = 100; // NOLINT(readability-magic-numbers): default page size
    int inspectOffset = 0;
    std::string inspectChange; // empty: all findings of the run
    int runsLimit = 20; // NOLINT(readability-magic-numbers): default page size
    std::string failOn; // empty: findings do not affect the exit code
    int keyBits = 256; // NOLINT(readability-magic-numbers): HMAC-SHA256 default key size
    std::string keyFormat = "base64";
    bool validateOnly = false;
    std::string verifyRunId;
    int findingId = 0;
    std::string closeActor;
    std::string closeReason;
    std::optional<std::string> acceptUntil;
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
