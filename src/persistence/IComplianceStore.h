#pragma once
#include "core/Result.h"
#include "core/Policy.h"
#include "persistence/IViolationStore.h"
#include <string>
#include <vector>
#include <optional>
#include <cstdint>

// How a finding relates to the previous successful run.
enum class FindingChange : std::uint8_t {
    Any,
    New,      // not reported by the previous run
    Ongoing,  // also reported by the previous run
    Resolved, // reported by the previous run, judged this time, and gone
    Unjudged  // reported by the previous run, but its source row was unusable this time
};

// Read-side view joining immutable evidence with mutable workflow status.
struct FindingView {
    int findingId = 0;
    std::string runId;
    std::string userId;
    ViolationType type = ViolationType::OrphanAccount;
    Severity severity = Severity::Medium;
    std::string detectedAt;
    FindingStatus status = FindingStatus::Open;
    std::string integrityHash;
    std::string statusUpdatedAt;
    std::string statusUpdatedBy;
    std::string closureReason;
    std::string detail;
    std::optional<FindingChange> change; // empty: database predates run comparison
    std::string acceptedUntil;           // empty: no exception in force
    std::string acceptedBy;
    std::string acceptanceReason;
};

struct RunInfo : RunRecord {
    std::string startedAt;
    std::string completedAt;
    RunStatus status = RunStatus::Running;
    int totalViolations = 0;
};

struct RunManifest {
    int expectedCount = 0;
    std::string signature;
    int algorithmVersion = 0;
};

// I9/I10: reads go through a dedicated query interface so the write path
// (IViolationStore) and read path can evolve independently.
class IComplianceQueryStore {
public:
    virtual ~IComplianceQueryStore() = default;

    virtual Result<bool> runExists(const std::string& runId) = 0;
    virtual Result<RunInfo> getRun(const std::string& runId) = 0;
    virtual Result<std::vector<FindingView>> queryFindings(
        const std::string& runId, int limit, int offset) = 0;
    virtual Result<int> countFindings(const std::string& runId) = 0;
    virtual Result<std::optional<RunManifest>> getRunManifest(const std::string& runId) = 0;
};
