#pragma once
#include "Identity.h"
#include "Policy.h"
#include "Result.h"
#include "../persistence/IViolationStore.h"
#include <unordered_map>
#include <unordered_set>
#include <string>
#include <string_view>
#include <array>
#include <optional>
#include <cstdint>
#include <vector>

class Reconciler {
public:
    explicit Reconciler(IViolationStore* store = nullptr,
                       std::string_view hmacKey = "",
                       const struct PolicyConfig* policy = nullptr);
    ~Reconciler();

    Reconciler(const Reconciler&) = delete;
    Reconciler& operator=(const Reconciler&) = delete;

    enum class RunMode : std::uint8_t { Normal, DryRun };

    struct ReconciliationResult {
        std::string runId;
        size_t orphanCount = 0;
        size_t missingCount = 0;
        size_t driftCount = 0;
        size_t indeterminateOrphanCount = 0;
        size_t indeterminateMissingCount = 0;
        bool success = false;
    };

    struct Exclusions {
        std::unordered_set<std::string> quarantinedHrIds;
        std::unordered_set<std::string> quarantinedTargetIds;
    };

    Result<ReconciliationResult> runReconciliation(
        const std::unordered_map<std::string, Identity>& hrSource,
        const std::unordered_map<std::string, Identity>& targetSystem,
        RunMode mode = RunMode::Normal,
        const Exclusions& exclusions = {},
        const std::string& sourceSystem = "HR_API"
    );

    // Current (V3) manifest: also covers the run's source, sizes and indeterminate counts.
    std::string manifestSignature(const RunRecord& run, const std::vector<std::string>& hashes) const;
    // V2 manifest, kept so runs sealed before schema v4 can still be verified.
    std::string manifestSignature(std::string_view runId, const std::vector<std::string>& hashes) const;
    // Without a detail this produces the V2 signature of older runs.
    std::string findingSignature(std::string_view runId, std::string_view uid,
                                 ViolationType type, Severity severity, std::string_view detectedAt,
                                 std::optional<std::string_view> detail = std::nullopt) const;

private:
    IViolationStore* store_;
    std::array<std::uint8_t, 32> hmacKey_;
    bool hasHmacKey_ = false;

    Severity orphanSeverity_ = Severity::Critical;
    Severity missingSeverity_ = Severity::Medium;
    Severity driftSeverity_ = Severity::High;

    std::string generateRunID();
    static std::string generateFallbackRunID();
    std::string computeHash(std::string_view uid, ViolationType type, Severity severity);
    static std::string hmacSha256(const std::uint8_t* key, size_t keyLen, std::string_view data);
    static std::string sha256(std::string_view data);
};
