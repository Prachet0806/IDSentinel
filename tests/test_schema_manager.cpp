#include <catch2/catch_test_macros.hpp>
#include <persistence/ComplianceStore.h>
#include <persistence/SchemaManager.h>
#include <persistence/IViolationStore.h>
#include <persistence/IComplianceStore.h>
#include <core/Policy.h>
#include <filesystem>
#include <sqlite3.h>

namespace {
std::filesystem::path tempDb(const std::string& name) {
    auto p = std::filesystem::temp_directory_path() / ("idsentinel_schema_" + name + ".db");
    std::error_code ec;
    std::filesystem::remove(p, ec);
    std::filesystem::remove(std::filesystem::path(p.string() + "-wal"), ec);
    std::filesystem::remove(std::filesystem::path(p.string() + "-shm"), ec);
    return p;
}

void removeDb(const std::filesystem::path& p) {
    std::error_code ec;
    std::filesystem::remove(p, ec);
    std::filesystem::remove(std::filesystem::path(p.string() + "-wal"), ec);
    std::filesystem::remove(std::filesystem::path(p.string() + "-shm"), ec);
}

int rawCount(const std::filesystem::path& p, const char* sql) {
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(p.string().c_str(), &db) == SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    int n = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return n;
}

void seedRunWithFindings(const std::filesystem::path& dbPath, const std::string& runId, int n) {
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());
    REQUIRE(store.startRun(RunRecord{ runId, "HR_API", "TARGET_SYSTEM" }).hasValue());
    REQUIRE(store.beginTransaction().hasValue());
    for (int i = 0; i < n; ++i) {
        ViolationRecord vr{ "user" + std::to_string(i), ViolationType::OrphanAccount, Severity::Critical };
        REQUIRE(store.logViolation(vr, runId, "hash" + std::to_string(i)).hasValue());
    }
    REQUIRE(store.commitTransaction().hasValue());
    REQUIRE(store.completeRun(runId, RunStatus::Success).hasValue());
}
} // namespace

TEST_CASE("SchemaManager - repeated init preserves history and findings", "[schema_manager]") {
    auto dbPath = tempDb("preserves_history");
    seedRunWithFindings(dbPath, "RUN_HIST", 5);

    const int findingsBefore = rawCount(dbPath, "SELECT COUNT(*) FROM finding_evidence;");
    const int historyBefore = rawCount(dbPath, "SELECT COUNT(*) FROM violation_history;");
    REQUIRE(findingsBefore == 5);
    REQUIRE(historyBefore == 5);

    // Reopening must be a non-destructive no-op, never a reset.
    {
        ComplianceStore reopen(dbPath);
        REQUIRE(reopen.init().hasValue());
    }
    {
        ComplianceStore reopen(dbPath);
        REQUIRE(reopen.init().hasValue());
        // A second open on the same handle is rejected, never re-applied.
        REQUIRE(reopen.init().hasError());
    }

    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM finding_evidence;") == findingsBefore);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM violation_history;") == historyBefore);

    // New runs still work after reopen and extend history monotonically.
    seedRunWithFindings(dbPath, "RUN_HIST_2", 2);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM finding_evidence;") == 7);

    removeDb(dbPath);
}

TEST_CASE("SchemaManager - schema version is stamped", "[schema_manager]") {
    auto dbPath = tempDb("version");
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
    }
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, "SELECT MAX(version) FROM schema_version;", -1, &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    REQUIRE(sqlite3_column_int(stmt, 0) == SchemaManager::kCurrentVersion);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    removeDb(dbPath);
}

TEST_CASE("SchemaManager upgrades v2 findings and status history without loss", "[schema_manager]") {
    auto dbPath = tempDb("upgrade_v2");
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    const char* v2 = R"SQL(
        CREATE TABLE schema_version(version INTEGER PRIMARY KEY);
        INSERT INTO schema_version(version) VALUES(2);
        CREATE TABLE recon_runs(run_id TEXT PRIMARY KEY,source_system TEXT NOT NULL,target_system TEXT NOT NULL,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,completed_at TIMESTAMP,
            status TEXT NOT NULL,total_violations INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE finding_evidence(finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL REFERENCES recon_runs(run_id),user_id TEXT NOT NULL,
            violation_type TEXT NOT NULL,severity TEXT NOT NULL,detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            integrity_hash TEXT NOT NULL);
        CREATE TABLE finding_status(finding_id INTEGER PRIMARY KEY REFERENCES finding_evidence(finding_id),
            status TEXT NOT NULL CHECK(status IN ('OPEN','REVIEW','REMEDIATED')),
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,updated_by TEXT NOT NULL DEFAULT 'system');
        CREATE TABLE finding_status_history(history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL REFERENCES finding_evidence(finding_id),old_status TEXT NOT NULL,
            new_status TEXT NOT NULL CHECK(new_status IN ('OPEN','REVIEW','REMEDIATED')),
            changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,changed_by TEXT NOT NULL DEFAULT 'system');
        CREATE TABLE run_manifests(run_id TEXT PRIMARY KEY REFERENCES recon_runs(run_id),
            algorithm_version INTEGER NOT NULL,expected_count INTEGER NOT NULL,signature TEXT NOT NULL);
        INSERT INTO recon_runs(run_id,source_system,target_system,status) VALUES('OLD','HR_API','TARGET_SYSTEM','SUCCESS');
        INSERT INTO finding_evidence(run_id,user_id,violation_type,severity,integrity_hash)
            VALUES('OLD','E123','ORPHAN_ACCOUNT','CRITICAL','sealed-hash');
        INSERT INTO finding_status(finding_id,status,updated_by) VALUES(1,'REVIEW','legacy-reviewer');
        INSERT INTO finding_status_history(finding_id,old_status,new_status,changed_by)
            VALUES(1,'OPEN','REVIEW','legacy-reviewer');
        INSERT INTO run_manifests VALUES('OLD',2,1,'old-signature');
    )SQL";
    REQUIRE(sqlite3_exec(db, v2, nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    {
        ComplianceStore reader(dbPath);
        REQUIRE(reader.openReadOnly().hasValue());
        REQUIRE_FALSE(reader.latestSuccessfulHrCount().value().has_value());
        REQUIRE_FALSE(reader.latestSuccessfulTargetCount().value().has_value());
        REQUIRE(reader.getRun("OLD").hasValue());
        REQUIRE(reader.queryFindings("OLD", 10, 0).value()[0].status == FindingStatus::Review);
    }
    {
        ComplianceStore writer(dbPath);
        REQUIRE(writer.openForWrite().hasValue());
        REQUIRE(writer.queryFindings("OLD", 10, 0).value()[0].status == FindingStatus::Review);
        REQUIRE(writer.closeFinding(1, "new-reviewer", "case closed").hasValue());
        REQUIRE(writer.getRunManifest("OLD").value()->algorithmVersion == 2);
        REQUIRE_FALSE(writer.getRun("OLD").value().targetIdentityCount.has_value());
    }
    REQUIRE(rawCount(dbPath, "SELECT occurrence_count FROM violation_history WHERE user_id='E123';") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM sqlite_master WHERE name='violation_history' AND type='view';") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'trg_manifest_no_%';") == 2);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM finding_evidence;") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM finding_status_history;") == 2);
    REQUIRE(rawCount(dbPath, "SELECT MAX(version) FROM schema_version;") == SchemaManager::kCurrentVersion);
    removeDb(dbPath);
}

TEST_CASE("ComplianceStore - openReadOnly never mutates durable state", "[schema_manager]") {
    auto dbPath = tempDb("readonly");

    // Writer leaves a RUNNING run behind (simulates an active reconciliation).
    ComplianceStore writer(dbPath);
    REQUIRE(writer.init().hasValue());
    REQUIRE(writer.startRun(RunRecord{ "RUN_ACTIVE", "HR_API", "TARGET_SYSTEM" }).hasValue());
    REQUIRE(writer.beginTransaction().hasValue());
    ViolationRecord vr{ "user1", ViolationType::OrphanAccount, Severity::Critical };
    REQUIRE(writer.logViolation(vr, "RUN_ACTIVE", "hash1").hasValue());
    REQUIRE(writer.commitTransaction().hasValue());

    // Read-only observer must see RUNNING and change nothing.
    {
        ComplianceStore reader(dbPath);
        REQUIRE(reader.openReadOnly().hasValue());
        IComplianceQueryStore& query = reader;
        auto run = query.getRun("RUN_ACTIVE");
        REQUIRE(run.hasValue());
        REQUIRE(run.value().status == RunStatus::Running);
        auto count = query.countFindings("RUN_ACTIVE");
        REQUIRE(count.hasValue());
        REQUIRE(count.value() == 1);
    }

    // The stale-run sweep belongs to the write path only: still RUNNING.
    {
        ComplianceStore observer(dbPath);
        REQUIRE(observer.openReadOnly().hasValue());
        IComplianceQueryStore& query = observer;
        REQUIRE(query.getRun("RUN_ACTIVE").value().status == RunStatus::Running);
    }

    // Writer can still complete normally afterwards.
    REQUIRE(writer.completeRun("RUN_ACTIVE", RunStatus::Success).hasValue());
    removeDb(dbPath);
}

TEST_CASE("ComplianceStore - openReadOnly fails closed without a database file", "[schema_manager]") {
    auto dbPath = tempDb("missing");
    removeDb(dbPath);

    ComplianceStore reader(dbPath);
    REQUIRE(reader.openReadOnly().hasError());
    // Read path must not create a database.
    REQUIRE_FALSE(std::filesystem::exists(dbPath));

    ComplianceStore memory(":memory:");
    REQUIRE(memory.openReadOnly().hasError());
}

TEST_CASE("SchemaManager - legacy schema fails closed and preserves data", "[schema_manager]") {
    auto dbPath = tempDb("legacy");

    // Simulate a pre-split database.
    {
        sqlite3* db = nullptr;
        REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
        char* errMsg = nullptr;
        REQUIRE(sqlite3_exec(db,
                             "CREATE TABLE compliance_findings(id INTEGER PRIMARY KEY, note TEXT);"
                             "INSERT INTO compliance_findings(note) VALUES ('legacy-row');",
                             nullptr, nullptr, &errMsg) == SQLITE_OK);
        sqlite3_close(db);
    }

    {
        ComplianceStore store(dbPath);
        auto r = store.init();
        REQUIRE(r.hasError());
        REQUIRE(r.error().code == "SCHEMA_LEGACY");
    }

    {
        ComplianceStore reader(dbPath);
        auto r = reader.openReadOnly();
        REQUIRE(r.hasError());
        REQUIRE(r.error().code == "SCHEMA_LEGACY");
    }

    // Legacy data is untouched.
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM compliance_findings;") == 1);

    removeDb(dbPath);
}

TEST_CASE("SchemaManager refuses a populated database with the main-branch schema", "[schema_manager][legacy]") {
    const auto dbPath = tempDb("main_branch_legacy");
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    const char* mainSchema = R"SQL(
        CREATE TABLE recon_runs (
            run_id TEXT PRIMARY KEY, source_system TEXT NOT NULL, target_system TEXT NOT NULL,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, completed_at TIMESTAMP,
            status TEXT CHECK(status IN ('RUNNING','SUCCESS','FAILED')),
            total_violations INTEGER DEFAULT 0
        );
        CREATE TABLE compliance_findings (
            finding_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
            user_id TEXT NOT NULL, violation_type TEXT NOT NULL,
            severity TEXT CHECK(severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, status TEXT DEFAULT 'OPEN',
            integrity_hash TEXT, FOREIGN KEY(run_id) REFERENCES recon_runs(run_id)
        );
        CREATE TABLE violation_history (
            user_id TEXT NOT NULL, violation_type TEXT NOT NULL,
            first_detected TIMESTAMP, last_detected TIMESTAMP,
            occurrence_count INTEGER DEFAULT 1, PRIMARY KEY (user_id, violation_type)
        );
        CREATE TRIGGER trg_update_history AFTER INSERT ON compliance_findings BEGIN
            UPDATE violation_history SET last_detected = NEW.detected_at,
                occurrence_count = occurrence_count + 1
            WHERE user_id = NEW.user_id AND violation_type = NEW.violation_type;
            INSERT OR IGNORE INTO violation_history
                (user_id, violation_type, first_detected, last_detected)
            VALUES (NEW.user_id, NEW.violation_type, NEW.detected_at, NEW.detected_at);
        END;
        CREATE TRIGGER trg_update_run_summary AFTER INSERT ON compliance_findings BEGIN
            UPDATE recon_runs SET total_violations = total_violations + 1
            WHERE run_id = NEW.run_id;
        END;
        INSERT INTO recon_runs (run_id, source_system, target_system, status)
            VALUES ('RUN_MAIN', 'HR_API', 'TARGET_SYSTEM', 'SUCCESS');
        INSERT INTO compliance_findings
            (run_id, user_id, violation_type, severity, integrity_hash)
            VALUES ('RUN_MAIN', '101', 'ORPHAN_ACCOUNT', 'CRITICAL', 'legacy-hash');
    )SQL";
    REQUIRE(sqlite3_exec(db, mainSchema, nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    REQUIRE(rawCount(dbPath, "SELECT total_violations FROM recon_runs WHERE run_id='RUN_MAIN';") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM violation_history;") == 1);

    {
        ComplianceStore writer(dbPath);
        const auto result = writer.openForWrite();
        REQUIRE(result.hasError());
        REQUIRE(result.error().code == "SCHEMA_LEGACY");
    }
    {
        ComplianceStore reader(dbPath);
        const auto result = reader.openReadOnly();
        REQUIRE(result.hasError());
        REQUIRE(result.error().code == "SCHEMA_LEGACY");
    }

    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM recon_runs;") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM compliance_findings;") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM violation_history;") == 1);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'trg_update_%';") == 2);
    REQUIRE(rawCount(dbPath, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_version';") == 0);
    removeDb(dbPath);
}
