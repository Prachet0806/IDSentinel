#pragma once
#include "core/Result.h"
#include "core/Policy.h"
#include <string>
#include <optional>
#include <cstddef>
#include <vector>

struct RunRecord {
    std::string runId;
    std::string sourceSystem;
    std::string targetSystem;
    std::optional<size_t> hrIdentityCount;
    std::optional<size_t> targetIdentityCount;
    // Accounts that could not be judged because their row was quarantined.
    std::optional<size_t> indeterminateOrphanCount;
    std::optional<size_t> indeterminateMissingCount;
};

struct ViolationRecord {
    std::string userId;
    ViolationType type;
    Severity severity;
    std::string detectedAt;
    std::string detail;
};

class IViolationStore {
public:
    virtual ~IViolationStore() = default;

    virtual Result<void> init() = 0;
    virtual Result<void> startRun(const RunRecord& record) = 0;
    virtual Result<void> logViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) = 0;
    virtual Result<void> beginTransaction() = 0;
    virtual Result<void> commitTransaction() = 0;
    virtual Result<void> rollbackTransaction() = 0;
    virtual Result<void> completeRun(const std::string& runId, RunStatus status) = 0;
    virtual Result<void> sealRun(const std::string& runId, int expectedCount, const std::string& signature) = 0;

    // Accounts this run could not judge, so later comparisons do not call them resolved.
    virtual Result<void> recordUnjudged(const std::string& runId, const std::vector<std::string>& userIds) = 0;

    // Bulk operations for performance
    virtual Result<void> prepareBulkInsert() = 0;
    virtual Result<void> bulkInsertViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) = 0;
    virtual Result<void> finalizeBulkInsert() = 0;
};
