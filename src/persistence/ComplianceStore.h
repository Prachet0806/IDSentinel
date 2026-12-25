#pragma once
#include "IViolationStore.h"
#include "IComplianceStore.h"
#include <sqlite3.h>
#include <string>
#include <filesystem>

class ComplianceStore final : public IViolationStore, public IComplianceQueryStore {
public:
    explicit ComplianceStore(const std::filesystem::path& dbPath, bool walMode = true, int busyTimeoutMs = 5000); // NOLINT(readability-magic-numbers): SQLite default busy timeout
    ~ComplianceStore() override;

    Result<void> init() override;
    // Write path: opens RW, runs SchemaManager::migrate(), recovers stale
    // RUNNING runs. init() delegates here for IViolationStore compatibility.
    Result<void> openForWrite();
    // Read path for inspect/verify: SQLITE_OPEN_READONLY, no migration, no
    // pragmas that write, no stale-run sweep. Never mutates durable state.
    Result<void> openReadOnly();
    Result<void> startRun(const RunRecord& record) override;
    Result<void> logViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) override;
    Result<void> beginTransaction() override;
    Result<void> commitTransaction() override;
    Result<void> rollbackTransaction() override;
    Result<void> completeRun(const std::string& runId, RunStatus status) override;
    Result<void> sealRun(const std::string& runId, int expectedCount, const std::string& signature) override;

    Result<void> recordUnjudged(const std::string& runId, const std::vector<std::string>& userIds) override;

    // Bulk operations for performance
    Result<void> prepareBulkInsert() override;
    Result<void> bulkInsertViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) override;
    Result<void> finalizeBulkInsert() override;

    // IComplianceQueryStore (read path)
    Result<bool> runExists(const std::string& runId) override;
    Result<RunInfo> getRun(const std::string& runId) override;
    Result<std::vector<FindingView>> queryFindings(
        const std::string& runId, int limit, int offset) override;
    Result<int> countFindings(const std::string& runId) override;
    Result<std::optional<RunManifest>> getRunManifest(const std::string& runId) override;
    Result<std::optional<size_t>> latestSuccessfulHrCount();
    Result<std::optional<size_t>> latestSuccessfulTargetCount();
    Result<std::vector<RunInfo>> listRuns(int limit);
    // The successful run before this one; empty for a first or unsuccessful run.
    Result<std::optional<std::string>> previousSuccessfulRun(const std::string& runId);
    // Findings filtered by change. Resolved and Unjudged come from the previous run.
    Result<std::vector<FindingView>> queryChanges(const std::string& runId, FindingChange change, int limit, int offset);
    Result<int> countChanges(const std::string& runId, FindingChange change);
    // Findings at or above a severity that no exception in force covers.
    Result<int> countUnaccepted(const std::string& runId, Severity minimum);
    // Accepts the finding wherever it recurs unchanged, through the given UTC date (YYYY-MM-DD).
    // An empty date withdraws an earlier exception.
    Result<void> acceptFinding(int findingId, const std::string& actor, const std::string& reason,
                               const std::optional<std::string>& until);
    Result<void> closeFinding(int findingId, const std::string& actor, const std::string& reason);

private:
    sqlite3* db_ = nullptr;
    std::filesystem::path dbPath_;
    bool walMode_;
    int busyTimeoutMs_;

    sqlite3_stmt* bulkStmt_ = nullptr;
    bool inTransaction_ = false;

    Result<void> execSimple(const std::string& sql, const std::string& context);
    Result<void> bindText(sqlite3_stmt* stmt, int index, const std::string& value);
    Result<void> bindInt(sqlite3_stmt* stmt, int index, int value);
    Result<void> insertFinding(sqlite3_stmt* stmt, const ViolationRecord& record, const std::string& runId, const std::string& integrityHash);
    Result<std::optional<size_t>> latestSuccessfulCount(const std::string& column, int sinceVersion);
    Result<int> countRows(const std::string& sql, const std::string& first, const std::optional<std::string>& second);
    Result<void> openDatabase(bool readOnly);
    void closeDatabase();
};
