#include "ComplianceStore.h"
#include "SchemaManager.h"
#include "core/IdentityId.h"
#include <spdlog/spdlog.h>
#include <sqlite3.h>
#include <array>
#include <limits>
#include <cstdint>

namespace {
constexpr const char* kInsertFindingSql =
    "INSERT INTO finding_evidence (run_id, user_id, violation_type, severity, integrity_hash, detected_at, detail) "
    "VALUES (?, ?, ?, ?, ?, COALESCE(NULLIF(?, ''), CURRENT_TIMESTAMP), ?);";
}

ComplianceStore::ComplianceStore(const std::filesystem::path& dbPath, bool walMode, int busyTimeoutMs)
    : dbPath_(dbPath), walMode_(walMode), busyTimeoutMs_(busyTimeoutMs) {}

ComplianceStore::~ComplianceStore() {
    closeDatabase();
}

Result<void> ComplianceStore::execSimple(const std::string& sql, const std::string& context) { // NOLINT(bugprone-easily-swappable-parameters): both arguments are labeled at call sites
    char* errMsg = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        std::string err = errMsg ? errMsg : "unknown";
        sqlite3_free(errMsg);
        SPDLOG_ERROR("DB {} failed: {}", context, err);
        return Result<void>::err(Error{ "SQLITE_ERROR", context + ": " + err });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::bindText(sqlite3_stmt* stmt, int index, const std::string& value) {
    int rc = sqlite3_bind_text64(stmt, index, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8);
    if (rc != SQLITE_OK) {
        SPDLOG_ERROR("SQLite bind text failed at index {}: {}", index, sqlite3_errmsg(db_));
        return Result<void>::err(Error{ "SQLITE_BIND", "bind text index " + std::to_string(index) });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::bindInt(sqlite3_stmt* stmt, int index, int value) {
    int rc = sqlite3_bind_int(stmt, index, value);
    if (rc != SQLITE_OK) {
        SPDLOG_ERROR("SQLite bind int failed at index {}: {}", index, sqlite3_errmsg(db_));
        return Result<void>::err(Error{ "SQLITE_BIND", "bind int index " + std::to_string(index) });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::init() {
    // Legacy entry point preserved for IViolationStore compatibility.
    // This is the write path; prefer openForWrite() explicitly.
    return openForWrite();
}

Result<void> ComplianceStore::openDatabase(bool readOnly) {
    if (db_ != nullptr) {
        return Result<void>::err(Error{ "DB_ALREADY_OPEN", "database connection already open" });
    }
    const std::string dbPathStr = dbPath_.string();
    const bool isMemory = (dbPathStr == ":memory:");
    if (readOnly && isMemory) {
        return Result<void>::err(
            Error{ "DB_READONLY_REQUIRES_FILE", "read-only open requires a database file" });
    }
    if (!readOnly && !isMemory && !dbPath_.parent_path().empty()) {
        std::filesystem::create_directories(dbPath_.parent_path());
    }

    const int rc = readOnly
        ? sqlite3_open_v2(dbPathStr.c_str(), &db_, SQLITE_OPEN_READONLY, nullptr)
        : sqlite3_open(dbPathStr.c_str(), &db_);
    if (rc != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "unknown";
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        SPDLOG_ERROR("Failed to open database: {}", err);
        return Result<void>::err(Error{ "SQLITE_OPEN", err });
    }
    sqlite3_busy_timeout(db_, busyTimeoutMs_);
    return Result<void>::ok();
}

void ComplianceStore::closeDatabase() {
    if (bulkStmt_ != nullptr) {
        sqlite3_finalize(bulkStmt_);
        bulkStmt_ = nullptr;
    }
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

Result<void> ComplianceStore::openForWrite() {
    if (auto r = openDatabase(false); r.hasError()) return r;

    if (auto r = execSimple("PRAGMA foreign_keys = ON;", "Enable foreign keys"); r.hasError()) {
        closeDatabase();
        return r;
    }
    if (auto r = execSimple("PRAGMA recursive_triggers = ON;", "Enable recursive triggers"); r.hasError()) {
        closeDatabase();
        return r;
    }
    // Trigger inserts use per-statement scratch files; on disk they make large runs several times slower.
    if (auto r = execSimple("PRAGMA temp_store = MEMORY;", "Keep scratch data in memory"); r.hasError()) {
        closeDatabase();
        return r;
    }
    if (walMode_) {
        if (auto r = execSimple("PRAGMA journal_mode = WAL;", "Enable WAL mode"); r.hasError()) {
            closeDatabase();
            return r;
        }
    }

    // Schema is owned exclusively by SchemaManager: idempotent migrate,
    // fail-closed on legacy or future schemas. Never drops history.
    if (auto r = SchemaManager::migrate(db_); r.hasError()) {
        closeDatabase();
        return r;
    }

    // I11 (write path only): any run still marked RUNNING belongs to a
    // previous process that died without completing. It must never
    // masquerade as successful. Read-only opens must NOT perform this
    // sweep (see openReadOnly).
    if (auto r = execSimple(
            "UPDATE recon_runs SET status='ABANDONED', completed_at=CURRENT_TIMESTAMP "
            "WHERE status='RUNNING';",
            "Abandon stale runs");
        r.hasError()) {
        closeDatabase();
        return r;
    }

    int abandoned = sqlite3_changes(db_);
    if (abandoned > 0) {
        SPDLOG_WARN("Marked {} stale RUNNING run(s) as ABANDONED", abandoned);
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::openReadOnly() {
    if (auto r = openDatabase(true); r.hasError()) return r;
    if (auto r = SchemaManager::validateReadOnly(db_); r.hasError()) {
        closeDatabase();
        return r;
    }
    // No migration or stale-run sweep: a read-only open never mutates state.
    return Result<void>::ok();
}

Result<void> ComplianceStore::startRun(const RunRecord& record) {
    const char* sql = "INSERT INTO recon_runs (run_id, source_system, target_system, status, hr_identity_count,"
                      " target_identity_count, indeterminate_orphans, indeterminate_missing)"
                      " VALUES (?, ?, ?, 'RUNNING', ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;

    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<void>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }

    auto cleanup = [&] { sqlite3_finalize(stmt); };

    if (auto r = bindText(stmt, 1, record.runId); r.hasError()) { cleanup(); return r; }
    if (auto r = bindText(stmt, 2, record.sourceSystem); r.hasError()) { cleanup(); return r; }
    if (auto r = bindText(stmt, 3, record.targetSystem); r.hasError()) { cleanup(); return r; }
    int index = 3;
    for (const auto& count : {record.hrIdentityCount, record.targetIdentityCount,
                              record.indeterminateOrphanCount, record.indeterminateMissingCount}) {
        ++index;
        const int countRc = count
            ? sqlite3_bind_int64(stmt, index, static_cast<sqlite3_int64>(*count))
            : sqlite3_bind_null(stmt, index);
        if (countRc != SQLITE_OK) { cleanup(); return Result<void>::err(Error{"SQLITE_BIND", sqlite3_errmsg(db_)}); }
    }

    int rc = sqlite3_step(stmt);
    cleanup();

    if (rc != SQLITE_DONE) {
        return Result<void>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    }

    inTransaction_ = false;
    return Result<void>::ok();
}

Result<void> ComplianceStore::completeRun(const std::string& runId, RunStatus status) {
    const char* sql = "UPDATE recon_runs SET status=?, completed_at=CURRENT_TIMESTAMP WHERE run_id=?;";
    sqlite3_stmt* stmt = nullptr;

    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<void>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }

    auto cleanup = [&] { sqlite3_finalize(stmt); };

    if (auto r = bindText(stmt, 1, std::string(toString(status))); r.hasError()) { cleanup(); return r; }
    if (auto r = bindText(stmt, 2, runId); r.hasError()) { cleanup(); return r; }

    int rc = sqlite3_step(stmt);
    cleanup();

    if (rc != SQLITE_DONE) {
        return Result<void>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    }
    // I10/I11: completing a nonexistent run must fail loudly, never silently.
    if (sqlite3_changes(db_) != 1) {
        return Result<void>::err(Error{ "RUN_NOT_FOUND", "No run found with run_id: " + runId });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::beginTransaction() {
    if (inTransaction_) {
        return Result<void>::err(Error{ "TRANSACTION", "Transaction already in progress" });
    }
    auto r = execSimple("BEGIN TRANSACTION;", "Begin transaction");
    if (!r.hasError()) inTransaction_ = true;
    return r;
}

Result<void> ComplianceStore::commitTransaction() {
    if (!inTransaction_) {
        return Result<void>::err(Error{ "TRANSACTION", "No transaction to commit" });
    }
    auto r = execSimple("COMMIT;", "Commit transaction");
    if (!r.hasError()) inTransaction_ = false;
    return r;
}

Result<void> ComplianceStore::rollbackTransaction() {
    if (!inTransaction_) {
        SPDLOG_WARN("Rollback called but no transaction active");
        return Result<void>::ok();
    }
    auto r = execSimple("ROLLBACK;", "Rollback transaction");
    if (!r.hasError()) inTransaction_ = false;
    return r;
}

Result<void> ComplianceStore::insertFinding(sqlite3_stmt* stmt, const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) {
    int index = 0;
    for (const std::string& value : {runId, record.userId, std::string(toString(record.type)),
                                     std::string(toString(record.severity)), integrityHash,
                                     record.detectedAt, record.detail}) {
        if (auto r = bindText(stmt, ++index, value); r.hasError()) return r;
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        return Result<void>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::logViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, kInsertFindingSql, -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<void>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }
    auto result = insertFinding(stmt, record, runId, integrityHash);
    sqlite3_finalize(stmt);
    return result;
}

Result<void> ComplianceStore::prepareBulkInsert() {
    if (sqlite3_prepare_v2(db_, kInsertFindingSql, -1, &bulkStmt_, nullptr) != SQLITE_OK) {
        return Result<void>::err(Error{ "SQLITE_PREPARE_BULK", sqlite3_errmsg(db_) });
    }
    return Result<void>::ok();
}

Result<void> ComplianceStore::bulkInsertViolation(const ViolationRecord& record, const std::string& runId, const std::string& integrityHash) {
    if (!bulkStmt_) return Result<void>::err(Error{ "BULK_INSERT", "Bulk insert not prepared" });

    sqlite3_reset(bulkStmt_);
    sqlite3_clear_bindings(bulkStmt_);
    return insertFinding(bulkStmt_, record, runId, integrityHash);
}

Result<void> ComplianceStore::finalizeBulkInsert() {
    if (bulkStmt_) {
        sqlite3_finalize(bulkStmt_);
        bulkStmt_ = nullptr;
    }
    return Result<void>::ok();
}

namespace {
// NULL-safe text column reader. sqlite3_column_text returns nullptr for
// SQL NULL; dereferencing it is undefined behavior.
std::string columnText(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    if (text == nullptr) return {};
    // Use the stored length: a NUL inside a value must survive for signature checks.
    return {reinterpret_cast<const char*>(text), static_cast<size_t>(sqlite3_column_bytes(stmt, index))};
}

std::optional<size_t> columnCount(sqlite3_stmt* stmt, int index) {
    if (sqlite3_column_type(stmt, index) == SQLITE_NULL) return std::nullopt;
    return static_cast<size_t>(sqlite3_column_int64(stmt, index));
}
}

Result<bool> ComplianceStore::runExists(const std::string& runId) {
    const char* sql = "SELECT 1 FROM recon_runs WHERE run_id = ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<bool>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }
    auto cleanup = [&] { sqlite3_finalize(stmt); };
    if (auto r = bindText(stmt, 1, runId); r.hasError()) { cleanup(); return Result<bool>::err(r.error()); }

    int rc = sqlite3_step(stmt);
    cleanup();
    if (rc == SQLITE_ROW) return Result<bool>::ok(true);
    if (rc == SQLITE_DONE) return Result<bool>::ok(false);
    return Result<bool>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
}

namespace {
// Read-only opens never migrate, so older schemas lack the newer columns.
std::string selectRuns(int schemaVersion) {
    return std::string("SELECT run_id, source_system, target_system, started_at,"
                       " completed_at, status, total_violations, ") +
        (schemaVersion >= 3 ? "hr_identity_count" : "NULL") +
        (schemaVersion >= 4 ? ", target_identity_count, indeterminate_orphans, indeterminate_missing" : ", NULL, NULL, NULL") +
        " FROM recon_runs";
}

RunInfo readRun(sqlite3_stmt* stmt) {
    RunInfo info;
    // NOLINTBEGIN(readability-magic-numbers): SQL projection column indexes
    info.runId = columnText(stmt, 0);
    info.sourceSystem = columnText(stmt, 1);
    info.targetSystem = columnText(stmt, 2);
    info.startedAt = columnText(stmt, 3);
    info.completedAt = columnText(stmt, 4);
    info.status = runStatusFromString(columnText(stmt, 5));
    info.totalViolations = sqlite3_column_int(stmt, 6);
    info.hrIdentityCount = columnCount(stmt, 7);
    info.targetIdentityCount = columnCount(stmt, 8);
    info.indeterminateOrphanCount = columnCount(stmt, 9);
    info.indeterminateMissingCount = columnCount(stmt, 10);
    // NOLINTEND(readability-magic-numbers)
    return info;
}

// ?1 is the run whose findings are listed, ?2 the run they are compared with.
constexpr const char* kInOtherRun =
    "EXISTS(SELECT 1 FROM finding_evidence o WHERE o.user_id=e.user_id"
    " AND o.violation_type=e.violation_type AND o.run_id=?2)";
constexpr const char* kUnjudgedInOtherRun =
    "EXISTS(SELECT 1 FROM unjudged_accounts u WHERE u.run_id=?2 AND u.user_id=e.user_id)";
constexpr const char* kExceptionInForce =
    " LEFT JOIN accepted_exceptions x ON x.exception_id="
    "(SELECT MAX(y.exception_id) FROM accepted_exceptions y WHERE y.user_id=e.user_id"
    " AND y.violation_type=e.violation_type AND y.detail=e.detail)"
    " AND x.expires_on >= date('now')";

std::string changeCondition(FindingChange change) {
    const std::string inOther = kInOtherRun;
    const std::string unjudged = kUnjudgedInOtherRun;
    switch (change) {
        case FindingChange::Any: return "";
        case FindingChange::New: return " AND NOT " + inOther;
        case FindingChange::Ongoing: return " AND " + inOther;
        case FindingChange::Resolved: return " AND NOT " + inOther + " AND NOT " + unjudged;
        case FindingChange::Unjudged: return " AND NOT " + inOther + " AND " + unjudged;
    }
    return "";
}

bool listsPreviousRun(FindingChange change) {
    return change == FindingChange::Resolved || change == FindingChange::Unjudged;
}

const Error kComparisonUnavailable{"SCHEMA_OLD",
    "This database predates run comparison; run reconcile once to upgrade it"};
}

Result<RunInfo> ComplianceStore::getRun(const std::string& runId) {
    auto version = SchemaManager::currentVersion(db_);
    if (version.hasError()) return Result<RunInfo>::err(version.error());
    const std::string sql = selectRuns(version.value()) + " WHERE run_id = ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<RunInfo>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }
    auto cleanup = [&] { sqlite3_finalize(stmt); };
    if (auto r = bindText(stmt, 1, runId); r.hasError()) { cleanup(); return Result<RunInfo>::err(r.error()); }

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        cleanup();
        return Result<RunInfo>::err(Error{ "RUN_NOT_FOUND", "No run found with run_id: " + runId });
    }
    if (rc != SQLITE_ROW) {
        cleanup();
        return Result<RunInfo>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    }
    try {
        RunInfo info = readRun(stmt);
        cleanup();
        return Result<RunInfo>::ok(std::move(info));
    } catch (const std::invalid_argument& e) {
        cleanup();
        return Result<RunInfo>::err(Error{ "DATA_CORRUPT", e.what() });
    }
}

Result<std::vector<RunInfo>> ComplianceStore::listRuns(int limit) {
    using Runs = Result<std::vector<RunInfo>>;
    auto version = SchemaManager::currentVersion(db_);
    if (version.hasError()) return Runs::err(version.error());
    const std::string sql = selectRuns(version.value()) + " ORDER BY started_at DESC, rowid DESC LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        return Runs::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    if (auto r = bindInt(stmt, 1, limit); r.hasError()) { sqlite3_finalize(stmt); return Runs::err(r.error()); }
    std::vector<RunInfo> runs;
    int rc = SQLITE_DONE;
    try {
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) runs.push_back(readRun(stmt));
    } catch (const std::invalid_argument& e) {
        sqlite3_finalize(stmt);
        return Runs::err(Error{"DATA_CORRUPT", e.what()});
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return Runs::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    return Runs::ok(std::move(runs));
}

Result<std::optional<std::string>> ComplianceStore::previousSuccessfulRun(const std::string& runId) {
    using Previous = Result<std::optional<std::string>>;
    const char* sql =
        "SELECT p.run_id FROM recon_runs c JOIN recon_runs p"
        " ON (p.started_at, p.rowid) < (c.started_at, c.rowid)"
        " WHERE c.run_id=? AND c.status='SUCCESS' AND p.status='SUCCESS'"
        " ORDER BY p.started_at DESC, p.rowid DESC LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK)
        return Previous::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    if (auto r = bindText(stmt, 1, runId); r.hasError()) { sqlite3_finalize(stmt); return Previous::err(r.error()); }
    const int rc = sqlite3_step(stmt);
    std::optional<std::string> previous;
    if (rc == SQLITE_ROW) previous = columnText(stmt, 0);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) return Previous::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    return Previous::ok(std::move(previous));
}

Result<std::vector<FindingView>> ComplianceStore::queryFindings(
    const std::string& runId, int limit, int offset
) {
    return queryChanges(runId, FindingChange::Any, limit, offset);
}

Result<std::vector<FindingView>> ComplianceStore::queryChanges( // NOLINT(readability-function-cognitive-complexity): one query with fail-fast row checks
    const std::string& runId, FindingChange change, int limit, int offset
) {
    auto version = SchemaManager::currentVersion(db_);
    if (version.hasError()) return Result<std::vector<FindingView>>::err(version.error());
    const bool comparable = version.value() >= 5;
    if (!comparable && change != FindingChange::Any) return Result<std::vector<FindingView>>::err(kComparisonUnavailable);
    auto previous = previousSuccessfulRun(runId);
    if (previous.hasError()) return Result<std::vector<FindingView>>::err(previous.error());
    if (listsPreviousRun(change) && !previous.value()) return Result<std::vector<FindingView>>::ok({});
    const std::string listed = listsPreviousRun(change) ? *previous.value() : runId;
    const std::string other = listsPreviousRun(change) ? runId : previous.value().value_or("");
    const std::string sql =
        std::string("SELECT e.finding_id, e.run_id, e.user_id, e.violation_type, e.severity,"
                    " e.detected_at, s.status, e.integrity_hash, s.updated_at, s.updated_by, ") +
        (version.value() >= 3 ? "s.closure_reason" : "NULL") +
        (version.value() >= 4 ? ", e.detail" : ", NULL") +
        (comparable ? std::string(", x.expires_on, x.accepted_by, x.reason, ") + kInOtherRun : ", NULL, NULL, NULL, ?2") +
        " FROM finding_evidence e"
        " JOIN finding_status s ON s.finding_id = e.finding_id" +
        (comparable ? kExceptionInForce : "") +
        " WHERE e.run_id = ?1" + changeCondition(change) +
        " ORDER BY e.finding_id LIMIT ?3 OFFSET ?4;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<std::vector<FindingView>>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }
    auto cleanup = [&] { sqlite3_finalize(stmt); };
    if (auto r = bindText(stmt, 1, listed); r.hasError()) { cleanup(); return Result<std::vector<FindingView>>::err(r.error()); }
    if (auto r = bindText(stmt, 2, other); r.hasError()) { cleanup(); return Result<std::vector<FindingView>>::err(r.error()); }
    if (auto r = bindInt(stmt, 3, limit); r.hasError()) { cleanup(); return Result<std::vector<FindingView>>::err(r.error()); }
    if (auto r = bindInt(stmt, 4, offset); r.hasError()) { cleanup(); return Result<std::vector<FindingView>>::err(r.error()); }

    std::vector<FindingView> findings;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        FindingView f;
        f.findingId = sqlite3_column_int(stmt, 0);
        f.runId = columnText(stmt, 1);
        f.userId = columnText(stmt, 2);
        try {
            f.type = violationTypeFromString(columnText(stmt, 3));
            f.severity = severityFromString(columnText(stmt, 4));
        } catch (const std::invalid_argument& e) {
            cleanup();
            return Result<std::vector<FindingView>>::err(Error{ "DATA_CORRUPT", e.what() });
        }
        f.detectedAt = columnText(stmt, 5);
        try {
            f.status = findingStatusFromString(columnText(stmt, 6)); // NOLINT(readability-magic-numbers): SQL projection column index
        } catch (const std::invalid_argument& e) {
            cleanup();
            return Result<std::vector<FindingView>>::err(Error{ "DATA_CORRUPT", e.what() });
        }
        f.integrityHash = columnText(stmt, 7); // NOLINT(readability-magic-numbers): SQL projection column index
        f.statusUpdatedAt = columnText(stmt, 8); // NOLINT(readability-magic-numbers): SQL projection column index
        f.statusUpdatedBy = columnText(stmt, 9); // NOLINT(readability-magic-numbers): SQL projection column index
        f.closureReason = columnText(stmt, 10); // NOLINT(readability-magic-numbers): SQL projection column index
        f.detail = columnText(stmt, 11); // NOLINT(readability-magic-numbers): SQL projection column index
        // NOLINTBEGIN(readability-magic-numbers): SQL projection column indexes
        f.acceptedUntil = columnText(stmt, 12);
        f.acceptedBy = columnText(stmt, 13);
        f.acceptanceReason = columnText(stmt, 14);
        if (change != FindingChange::Any) f.change = change;
        else if (comparable) f.change = sqlite3_column_int(stmt, 15) != 0 ? FindingChange::Ongoing : FindingChange::New;
        // NOLINTEND(readability-magic-numbers)
        findings.emplace_back(std::move(f));
    }
    cleanup();
    if (rc != SQLITE_DONE) {
        return Result<std::vector<FindingView>>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    }
    return Result<std::vector<FindingView>>::ok(std::move(findings));
}

Result<int> ComplianceStore::countRows(const std::string& sql, const std::string& first, const std::optional<std::string>& second) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return Result<int>::err(Error{ "SQLITE_PREPARE", sqlite3_errmsg(db_) });
    }
    auto bound = bindText(stmt, 1, first);
    if (!bound.hasError() && second) bound = bindText(stmt, 2, *second);
    if (bound.hasError()) { sqlite3_finalize(stmt); return Result<int>::err(bound.error()); }
    const int rc = sqlite3_step(stmt);
    const int count = rc == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) return Result<int>::err(Error{ "SQLITE_EXEC", sqlite3_errmsg(db_) });
    return Result<int>::ok(count);
}

Result<int> ComplianceStore::countFindings(const std::string& runId) {
    return countRows("SELECT COUNT(*) FROM finding_evidence WHERE run_id = ?;", runId, std::nullopt);
}

Result<int> ComplianceStore::countChanges(const std::string& runId, FindingChange change) {
    if (change == FindingChange::Any) return countFindings(runId);
    auto version = SchemaManager::currentVersion(db_);
    if (version.hasError()) return Result<int>::err(version.error());
    if (version.value() < 5) return Result<int>::err(kComparisonUnavailable);
    auto previous = previousSuccessfulRun(runId);
    if (previous.hasError()) return Result<int>::err(previous.error());
    const std::string sql = "SELECT COUNT(*) FROM finding_evidence e WHERE e.run_id=?1" + changeCondition(change) + ";";
    if (!listsPreviousRun(change)) return countRows(sql, runId, previous.value().value_or(""));
    if (!previous.value()) return Result<int>::ok(0);
    return countRows(sql, *previous.value(), runId);
}

Result<int> ComplianceStore::countUnaccepted(const std::string& runId, Severity minimum) {
    std::string severities;
    for (const Severity severity : {Severity::Critical, Severity::High, Severity::Medium, Severity::Low}) {
        if (severity > minimum) break; // declared from most to least severe
        severities += (severities.empty() ? "'" : ",'") + std::string(toString(severity)) + "'";
    }
    return countRows(std::string("SELECT COUNT(*) FROM finding_evidence e") + kExceptionInForce +
        " WHERE e.run_id=?1 AND x.exception_id IS NULL AND e.severity IN (" + severities + ");", runId, std::nullopt);
}

Result<void> ComplianceStore::recordUnjudged(const std::string& runId, const std::vector<std::string>& userIds) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO unjudged_accounts(run_id, user_id) VALUES (?, ?);", -1, &stmt, nullptr) != SQLITE_OK)
        return Result<void>::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    auto result = bindText(stmt, 1, runId);
    for (const auto& id : userIds) {
        if (!result.hasError()) result = bindText(stmt, 2, id);
        if (result.hasError()) break;
        if (sqlite3_step(stmt) != SQLITE_DONE) result = Result<void>::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
        sqlite3_reset(stmt);
    }
    sqlite3_finalize(stmt);
    return result;
}

Result<void> ComplianceStore::acceptFinding(int findingId, const std::string& actor, const std::string& reason, // NOLINT(bugprone-easily-swappable-parameters): actor and reason have distinct validated roles
                                            const std::optional<std::string>& until) {
    if (trimWhitespace(actor).empty() || trimWhitespace(reason).empty())
        return Result<void>::err(Error{"VALIDATION", "Actor and reason are required"});
    if (until) {
        // SQLite normalizes impossible dates such as 2026-02-30, so they do not round-trip.
        auto valid = countRows("SELECT date(?1) IS ?1 AND ?1 >= date('now');", *until, std::nullopt);
        if (valid.hasError()) return Result<void>::err(valid.error());
        if (valid.value() == 0)
            return Result<void>::err(Error{"VALIDATION", "Expiry must be a date from today (UTC) on, as YYYY-MM-DD"});
    }
    const char* sql =
        "INSERT INTO accepted_exceptions(finding_id,user_id,violation_type,detail,accepted_by,reason,expires_on)"
        " SELECT e.finding_id,e.user_id,e.violation_type,e.detail,?2,?3,?4 FROM finding_evidence e"
        " JOIN recon_runs r ON r.run_id=e.run_id"
        // Findings from before schema v4 have no detail to match later runs with.
        " WHERE e.finding_id=?1 AND r.status='SUCCESS' AND r.target_identity_count IS NOT NULL;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK)
        return Result<void>::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    auto bound = bindInt(stmt, 1, findingId);
    if (!bound.hasError()) bound = bindText(stmt, 2, actor);
    if (!bound.hasError()) bound = bindText(stmt, 3, reason);
    if (!bound.hasError() && until) bound = bindText(stmt, 4, *until); // unbound means NULL
    if (bound.hasError()) { sqlite3_finalize(stmt); return bound; }
    const int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return Result<void>::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    if (sqlite3_changes(db_) != 1) return Result<void>::err(Error{"FINDING_NOT_FOUND",
        "No such finding in a successful run, or it was recorded by an older version; use one from a newer run"});
    return Result<void>::ok();
}

Result<void> ComplianceStore::sealRun(const std::string& runId, int expectedCount, const std::string& signature) {
    if (!inTransaction_) return Result<void>::err(Error{"TRANSACTION", "Run sealing requires an active transaction"});
    const char* sql = "INSERT INTO run_manifests(run_id, algorithm_version, expected_count, signature) VALUES (?, 3, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK)
        return Result<void>::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    auto a = bindText(stmt, 1, runId);
    auto b = bindInt(stmt, 2, expectedCount);
    auto c = bindText(stmt, 3, signature);
    if (a.hasError() || b.hasError() || c.hasError()) {
        sqlite3_finalize(stmt);
        return Result<void>::err(a.hasError() ? a.error() : b.hasError() ? b.error() : c.error());
    }
    const int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return Result<void>::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    return Result<void>::ok();
}

Result<std::optional<RunManifest>> ComplianceStore::getRunManifest(const std::string& runId) {
    const char* sql = "SELECT expected_count, signature, algorithm_version FROM run_manifests WHERE run_id=? AND algorithm_version IN (2, 3);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK)
        return Result<std::optional<RunManifest>>::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    auto bound = bindText(stmt, 1, runId);
    if (bound.hasError()) {
        sqlite3_finalize(stmt);
        return Result<std::optional<RunManifest>>::err(bound.error());
    }
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return Result<std::optional<RunManifest>>::ok(std::nullopt);
    }
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return Result<std::optional<RunManifest>>::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    }
    RunManifest manifest{sqlite3_column_int(stmt, 0), columnText(stmt, 1), sqlite3_column_int(stmt, 2)};
    sqlite3_finalize(stmt);
    return Result<std::optional<RunManifest>>::ok(std::move(manifest));
}

Result<std::optional<size_t>> ComplianceStore::latestSuccessfulHrCount() {
    return latestSuccessfulCount("hr_identity_count", 3);
}

Result<std::optional<size_t>> ComplianceStore::latestSuccessfulTargetCount() {
    return latestSuccessfulCount("target_identity_count", 4);
}

// column is always one of the literals above, never user input.
Result<std::optional<size_t>> ComplianceStore::latestSuccessfulCount(const std::string& column, int sinceVersion) {
    auto version = SchemaManager::currentVersion(db_);
    if (version.hasError()) return Result<std::optional<size_t>>::err(version.error());
    if (version.value() < sinceVersion) return Result<std::optional<size_t>>::ok(std::nullopt);
    const std::string sql =
        "SELECT " + column + " FROM recon_runs"
        " WHERE status='SUCCESS' AND " + column + " > 0"
        " ORDER BY completed_at DESC, rowid DESC LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        return Result<std::optional<size_t>>::err(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return Result<std::optional<size_t>>::ok(std::nullopt);
    }
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return Result<std::optional<size_t>>::err(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    }
    const sqlite3_int64 count = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (count < 0 || static_cast<std::uint64_t>(count) > (std::numeric_limits<size_t>::max)())
        return Result<std::optional<size_t>>::err(Error{"DATA_CORRUPT", "Invalid previous identity count"});
    return Result<std::optional<size_t>>::ok(static_cast<size_t>(count));
}

Result<void> ComplianceStore::closeFinding( // NOLINT(readability-function-cognitive-complexity): transactional closure validates each step and rolls back on error
    int findingId, const std::string& actor, const std::string& reason) { // NOLINT(bugprone-easily-swappable-parameters): actor and reason have distinct validated roles
    if (findingId <= 0 || actor.find_first_not_of(" \t\r\n") == std::string::npos ||
        reason.find_first_not_of(" \t\r\n") == std::string::npos) {
        return Result<void>::err(Error{"VALIDATION", "Finding ID, actor, and reason are required"});
    }
    if (inTransaction_) return Result<void>::err(Error{"TRANSACTION", "Transaction already in progress"});
    if (auto r = execSimple("BEGIN IMMEDIATE;", "Begin finding closure"); r.hasError()) return r;
    inTransaction_ = true;
    const auto fail = [&](const Error& error) {
        if (auto rollback = rollbackTransaction(); rollback.hasError())
            SPDLOG_ERROR("Finding closure rollback failed: {}", rollback.error().message);
        return Result<void>::err(error);
    };

    const char* lookupSql =
        "SELECT s.status, r.status FROM finding_status s"
        " JOIN finding_evidence e ON e.finding_id=s.finding_id"
        " JOIN recon_runs r ON r.run_id=e.run_id WHERE s.finding_id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, lookupSql, -1, &stmt, nullptr) != SQLITE_OK)
        return fail(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    if (auto r = bindInt(stmt, 1, findingId); r.hasError()) {
        sqlite3_finalize(stmt);
        return fail(r.error());
    }
    const int lookupRc = sqlite3_step(stmt);
    std::string status;
    std::string runStatus;
    if (lookupRc == SQLITE_ROW) {
        status = columnText(stmt, 0);
        runStatus = columnText(stmt, 1);
    }
    sqlite3_finalize(stmt);
    if (lookupRc == SQLITE_DONE) return fail(Error{"FINDING_NOT_FOUND", "Finding not found"});
    if (lookupRc != SQLITE_ROW) return fail(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    if (runStatus != "SUCCESS") return fail(Error{"FINDING_RUN_NOT_SUCCESS", "Only findings from successful runs can be closed"});
    if (status == "CLOSED") return fail(Error{"FINDING_ALREADY_CLOSED", "Finding is already closed"});

    const char* updateSql =
        "UPDATE finding_status SET status='CLOSED', updated_at=CURRENT_TIMESTAMP,"
        " updated_by=?, closure_reason=? WHERE finding_id=? AND status<>'CLOSED';";
    if (sqlite3_prepare_v2(db_, updateSql, -1, &stmt, nullptr) != SQLITE_OK)
        return fail(Error{"SQLITE_PREPARE", sqlite3_errmsg(db_)});
    auto actorBind = bindText(stmt, 1, actor);
    auto reasonBind = bindText(stmt, 2, reason);
    auto idBind = bindInt(stmt, 3, findingId);
    if (actorBind.hasError() || reasonBind.hasError() || idBind.hasError()) {
        sqlite3_finalize(stmt);
        return fail(actorBind.hasError() ? actorBind.error() : reasonBind.hasError() ? reasonBind.error() : idBind.error());
    }
    const int updateRc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (updateRc != SQLITE_DONE) return fail(Error{"SQLITE_EXEC", sqlite3_errmsg(db_)});
    if (sqlite3_changes(db_) != 1) return fail(Error{"FINDING_CONFLICT", "Finding status changed before closure"});
    if (auto r = commitTransaction(); r.hasError()) return fail(r.error());
    return Result<void>::ok();
}
