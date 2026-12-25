#include <catch2/catch_test_macros.hpp>
#include <persistence/ComplianceStore.h>
#include <persistence/IViolationStore.h>
#include <persistence/IComplianceStore.h>
#include <core/Policy.h>
#include <filesystem>
#include <sqlite3.h>

namespace {
std::filesystem::path tempDb(const std::string& name) {
    auto p = std::filesystem::temp_directory_path() / ("idsentinel_" + name + ".db");
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return p;
}
}

TEST_CASE("ComplianceStore - init creates schema", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    auto result = store.init();
    REQUIRE(result.hasValue());
}

TEST_CASE("ComplianceStore - startRun and completeRun", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    RunRecord record{ "RUN_TEST_1", "HR_API", "TARGET_SYSTEM" };
    auto r = store.startRun(record);
    REQUIRE(r.hasValue());

    r = store.completeRun("RUN_TEST_1", RunStatus::Success);
    REQUIRE(r.hasValue());
}

TEST_CASE("ComplianceStore uses latest successful measured HR count", "[compliance_store]") {
    ComplianceStore store(":memory:");
    REQUIRE(store.init().hasValue());
    REQUIRE_FALSE(store.latestSuccessfulHrCount().value().has_value());
    REQUIRE(store.startRun(RunRecord{"OLD", "HR_API", "TARGET_SYSTEM"}).hasValue());
    REQUIRE(store.completeRun("OLD", RunStatus::Success).hasValue());
    REQUIRE_FALSE(store.latestSuccessfulHrCount().value().has_value());
    REQUIRE(store.startRun(RunRecord{"GOOD", "HR_API", "TARGET_SYSTEM", size_t{100}}).hasValue());
    REQUIRE(store.completeRun("GOOD", RunStatus::Success).hasValue());
    REQUIRE(store.startRun(RunRecord{"FAILED", "HR_API", "TARGET_SYSTEM", size_t{10}}).hasValue());
    REQUIRE(store.completeRun("FAILED", RunStatus::Failed).hasValue());
    auto count = store.latestSuccessfulHrCount();
    REQUIRE(count.hasValue());
    REQUIRE(count.value() == 100);
}

TEST_CASE("ComplianceStore closes finding with an auditable reason", "[compliance_store]") {
    auto dbPath = tempDb("close_finding");
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        REQUIRE(store.startRun(RunRecord{"RUN_CLOSE", "HR_API", "TARGET_SYSTEM", size_t{1}}).hasValue());
        REQUIRE(store.logViolation(ViolationRecord{"E123", ViolationType::OrphanAccount, Severity::Critical},
                                   "RUN_CLOSE", "original-hash").hasValue());
        REQUIRE(store.completeRun("RUN_CLOSE", RunStatus::Success).hasValue());
        auto before = store.queryFindings("RUN_CLOSE", 10, 0);
        REQUIRE(before.hasValue());
        const int findingId = before.value()[0].findingId;
        REQUIRE(store.closeFinding(findingId, "reviewer", "HR source corrected").hasValue());
        auto after = store.queryFindings("RUN_CLOSE", 10, 0);
        REQUIRE(after.hasValue());
        REQUIRE(after.value()[0].status == FindingStatus::Closed);
        REQUIRE(after.value()[0].statusUpdatedBy == "reviewer");
        REQUIRE(after.value()[0].closureReason == "HR source corrected");
        REQUIRE(after.value()[0].integrityHash == "original-hash");
        REQUIRE(store.closeFinding(findingId, "reviewer", "again").error().code == "FINDING_ALREADY_CLOSED");
        REQUIRE(store.closeFinding(999999, "reviewer", "unknown").error().code == "FINDING_NOT_FOUND");
        REQUIRE(store.closeFinding(findingId, "reviewer", "  ").error().code == "VALIDATION");
        REQUIRE(store.startRun(RunRecord{"RUN_FAILED", "HR_API", "TARGET_SYSTEM"}).hasValue());
        REQUIRE(store.logViolation(ViolationRecord{"E999", ViolationType::OrphanAccount, Severity::High},
                                   "RUN_FAILED", "failed-hash").hasValue());
        REQUIRE(store.completeRun("RUN_FAILED", RunStatus::Failed).hasValue());
        const int failedFinding = store.queryFindings("RUN_FAILED", 10, 0).value()[0].findingId;
        REQUIRE(store.closeFinding(failedFinding, "reviewer", "invalid run").error().code == "FINDING_RUN_NOT_SUCCESS");
    }
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db,
        "SELECT old_status,new_status,changed_by,reason FROM finding_status_history;", -1, &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0))) == "OPEN");
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1))) == "CLOSED");
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2))) == "reviewer");
    REQUIRE(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3))) == "HR source corrected");
    REQUIRE(sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
}

TEST_CASE("ComplianceStore - completeRun on missing run fails", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    // I10: completing a nonexistent run must fail loudly (RUN_NOT_FOUND),
    // never silently succeed.
    auto r = store.completeRun("RUN_DOES_NOT_EXIST", RunStatus::Success);
    REQUIRE(r.hasError());
    REQUIRE(r.error().code == "RUN_NOT_FOUND");
}

TEST_CASE("ComplianceStore - transaction lifecycle", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    RunRecord record{ "RUN_TEST_2", "HR_API", "TARGET_SYSTEM" };
    REQUIRE(store.startRun(record).hasValue());

    REQUIRE(store.beginTransaction().hasValue());
    REQUIRE(store.commitTransaction().hasValue());

    // Rollback without transaction should not error
    REQUIRE(store.rollbackTransaction().hasValue());
}

TEST_CASE("ComplianceStore - logViolation persists and is queryable", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    RunRecord record{ "RUN_TEST_3", "HR_API", "TARGET_SYSTEM" };
    REQUIRE(store.startRun(record).hasValue());
    REQUIRE(store.beginTransaction().hasValue());

    ViolationRecord vr{ "user123", ViolationType::OrphanAccount, Severity::Critical };
    REQUIRE(store.logViolation(vr, "RUN_TEST_3", "hash123").hasValue());

    REQUIRE(store.commitTransaction().hasValue());
    REQUIRE(store.completeRun("RUN_TEST_3", RunStatus::Success).hasValue());

    // Verify through the query interface on the SAME connection
    IComplianceQueryStore& query = store;
    auto exists = query.runExists("RUN_TEST_3");
    REQUIRE(exists.hasValue());
    REQUIRE(exists.value() == true);

    auto missing = query.runExists("RUN_NOPE");
    REQUIRE(missing.hasValue());
    REQUIRE(missing.value() == false);

    auto run = query.getRun("RUN_TEST_3");
    REQUIRE(run.hasValue());
    REQUIRE(run.value().status == RunStatus::Success);
    REQUIRE(run.value().totalViolations == 1);

    auto count = query.countFindings("RUN_TEST_3");
    REQUIRE(count.hasValue());
    REQUIRE(count.value() == 1);

    auto findings = query.queryFindings("RUN_TEST_3", 100, 0);
    REQUIRE(findings.hasValue());
    REQUIRE(findings.value().size() == 1);
    REQUIRE(findings.value()[0].userId == "user123");
    REQUIRE(findings.value()[0].type == ViolationType::OrphanAccount);
    REQUIRE(findings.value()[0].severity == Severity::Critical);
    REQUIRE(findings.value()[0].status == FindingStatus::Open);
    REQUIRE(findings.value()[0].integrityHash == "hash123");
}

TEST_CASE("ComplianceStore - getRun on missing run fails", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    IComplianceQueryStore& query = store;
    auto run = query.getRun("RUN_NOPE");
    REQUIRE(run.hasError());
    REQUIRE(run.error().code == "RUN_NOT_FOUND");
}

TEST_CASE("ComplianceStore - bulk insert", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    RunRecord record{ "RUN_TEST_4", "HR_API", "TARGET_SYSTEM" };
    REQUIRE(store.startRun(record).hasValue());
    REQUIRE(store.beginTransaction().hasValue());
    REQUIRE(store.prepareBulkInsert().hasValue());

    for (int i = 0; i < 100; ++i) {
        ViolationRecord vr{ "user" + std::to_string(i), ViolationType::OrphanAccount, Severity::Critical };
        REQUIRE(store.bulkInsertViolation(vr, "RUN_TEST_4", "hash" + std::to_string(i)).hasValue());
    }

    REQUIRE(store.finalizeBulkInsert().hasValue());
    REQUIRE(store.commitTransaction().hasValue());
    REQUIRE(store.completeRun("RUN_TEST_4", RunStatus::Success).hasValue());

    IComplianceQueryStore& query = store;
    auto count = query.countFindings("RUN_TEST_4");
    REQUIRE(count.hasValue());
    REQUIRE(count.value() == 100);

    // Pagination: page 1 and page 2 partition the findings
    auto page1 = query.queryFindings("RUN_TEST_4", 30, 0);
    auto page2 = query.queryFindings("RUN_TEST_4", 30, 30);
    auto page4 = query.queryFindings("RUN_TEST_4", 30, 90);
    REQUIRE(page1.hasValue());
    REQUIRE(page2.hasValue());
    REQUIRE(page4.hasValue());
    REQUIRE(page1.value().size() == 30);
    REQUIRE(page2.value().size() == 30);
    REQUIRE(page4.value().size() == 10);
    REQUIRE(page1.value()[0].findingId != page2.value()[0].findingId);
}

TEST_CASE("ComplianceStore - trigger updates run summary", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath);
    REQUIRE(store.init().hasValue());

    RunRecord record{ "RUN_TEST_5", "HR_API", "TARGET_SYSTEM" };
    REQUIRE(store.startRun(record).hasValue());
    REQUIRE(store.beginTransaction().hasValue());

    ViolationRecord vr1{ "user1", ViolationType::OrphanAccount, Severity::Critical };
    ViolationRecord vr2{ "user2", ViolationType::MissingAccount, Severity::Medium };
    REQUIRE(store.logViolation(vr1, "RUN_TEST_5", "hash1").hasValue());
    REQUIRE(store.logViolation(vr2, "RUN_TEST_5", "hash2").hasValue());

    REQUIRE(store.commitTransaction().hasValue());
    REQUIRE(store.completeRun("RUN_TEST_5", RunStatus::Success).hasValue());

    IComplianceQueryStore& query = store;
    auto run = query.getRun("RUN_TEST_5");
    REQUIRE(run.hasValue());
    REQUIRE(run.value().totalViolations == 2);
}

TEST_CASE("ComplianceStore - stale RUNNING runs are abandoned on init", "[compliance_store]") {
    auto dbPath = tempDb("stale_runs");

    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        RunRecord record{ "RUN_STALE", "HR_API", "TARGET_SYSTEM" };
        REQUIRE(store.startRun(record).hasValue());
        // Store destructs without completeRun: simulates a crashed process.
    }

    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());

        IComplianceQueryStore& query = store;
        auto run = query.getRun("RUN_STALE");
        REQUIRE(run.hasValue());
        // I11: the orphaned RUNNING run must not masquerade as successful.
        REQUIRE(run.value().status == RunStatus::Abandoned);
    }

    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
}

TEST_CASE("ComplianceStore - evidence is immutable", "[compliance_store]") {
    auto dbPath = tempDb("immutable");

    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        RunRecord record{ "RUN_IMM", "HR_API", "TARGET_SYSTEM" };
        REQUIRE(store.startRun(record).hasValue());
        ViolationRecord vr{ "user1", ViolationType::OrphanAccount, Severity::Critical };
        REQUIRE(store.logViolation(vr, "RUN_IMM", "hash1").hasValue());
        REQUIRE(store.completeRun("RUN_IMM", RunStatus::Success).hasValue());
    }

    // I8: direct UPDATE/DELETE against finding_evidence must be rejected
    // by the guard triggers, verified over a second connection.
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);

    char* errMsg = nullptr;
    int rc = sqlite3_exec(db, "UPDATE finding_evidence SET severity='LOW' WHERE finding_id=1;",
                          nullptr, nullptr, &errMsg);
    REQUIRE(rc != SQLITE_OK);
    std::string updateErr = errMsg ? errMsg : "";
    sqlite3_free(errMsg);
    REQUIRE(updateErr.find("immutable") != std::string::npos);

    rc = sqlite3_exec(db, "DELETE FROM finding_evidence WHERE finding_id=1;",
                      nullptr, nullptr, &errMsg);
    REQUIRE(rc != SQLITE_OK);
    std::string deleteErr = errMsg ? errMsg : "";
    sqlite3_free(errMsg);
    REQUIRE(deleteErr.find("immutable") != std::string::npos);

    // Evidence row is untouched; status workflow still mutable.
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, "SELECT severity FROM finding_evidence WHERE finding_id=1;",
                               -1, &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    const unsigned char* sev = sqlite3_column_text(stmt, 0);
    REQUIRE(sev != nullptr);
    REQUIRE(std::string(reinterpret_cast<const char*>(sev)) == "CRITICAL");
    sqlite3_finalize(stmt);

    rc = sqlite3_exec(db, "UPDATE finding_status SET status='REVIEW' WHERE finding_id=1;",
                      nullptr, nullptr, &errMsg);
    REQUIRE(rc == SQLITE_OK);

    // I9: the status transition left an audit row.
    REQUIRE(sqlite3_prepare_v2(db, "SELECT old_status, new_status FROM finding_status_history WHERE finding_id=1;",
                               -1, &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    const unsigned char* oldS = sqlite3_column_text(stmt, 0);
    const unsigned char* newS = sqlite3_column_text(stmt, 1);
    REQUIRE(oldS != nullptr);
    REQUIRE(newS != nullptr);
    REQUIRE(std::string(reinterpret_cast<const char*>(oldS)) == "OPEN");
    REQUIRE(std::string(reinterpret_cast<const char*>(newS)) == "REVIEW");
    sqlite3_finalize(stmt);

    sqlite3_close(db);
    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
}

TEST_CASE("ComplianceStore - WAL mode enabled", "[compliance_store]") {
    std::filesystem::path dbPath = ":memory:";
    ComplianceStore store(dbPath, true, 5000);
    REQUIRE(store.init().hasValue());
    // WAL mode on :memory: may not work, but shouldn't crash
}

TEST_CASE("ComplianceStore compares a run with the previous successful one", "[compliance_store][changes]") {
    ComplianceStore store(":memory:");
    REQUIRE(store.init().hasValue());
    const auto run = [&](const std::string& id, RunStatus status, const std::vector<std::string>& users,
                         const std::vector<std::string>& unjudged = {}) {
        REQUIRE(store.startRun(RunRecord{id, "HR_API", "TARGET_SYSTEM", size_t{9}, size_t{9}}).hasValue());
        for (const auto& user : users) {
            REQUIRE(store.logViolation(ViolationRecord{user, ViolationType::OrphanAccount, Severity::High, "", "N"}, id, "h").hasValue());
        }
        REQUIRE(store.recordUnjudged(id, unjudged).hasValue());
        REQUIRE(store.completeRun(id, status).hasValue());
    };
    run("FIRST", RunStatus::Success, {"A", "B", "C"});
    run("BROKEN", RunStatus::Failed, {"D"}); // must not become the baseline
    run("SECOND", RunStatus::Success, {"A", "D"}, {"C"});

    REQUIRE_FALSE(store.previousSuccessfulRun("FIRST").value().has_value());
    REQUIRE(store.countChanges("FIRST", FindingChange::New).value() == 3);
    REQUIRE(store.countChanges("FIRST", FindingChange::Resolved).value() == 0);
    REQUIRE(store.previousSuccessfulRun("SECOND").value() == "FIRST");

    const auto only = [&](FindingChange change) {
        auto rows = store.queryChanges("SECOND", change, 10, 0);
        REQUIRE(rows.hasValue());
        REQUIRE(rows.value().size() == 1);
        REQUIRE(store.countChanges("SECOND", change).value() == 1);
        REQUIRE(rows.value()[0].change == change);
        return rows.value()[0].userId;
    };
    REQUIRE(only(FindingChange::Ongoing) == "A");
    REQUIRE(only(FindingChange::New) == "D");
    REQUIRE(only(FindingChange::Resolved) == "B");
    REQUIRE(only(FindingChange::Unjudged) == "C"); // its row was unusable, so not resolved
    REQUIRE(store.queryFindings("SECOND", 10, 0).value()[0].change == FindingChange::Ongoing);
    REQUIRE(store.listRuns(2).value().size() == 2);
    REQUIRE(store.listRuns(2).value()[0].runId == "SECOND");
}

TEST_CASE("ComplianceStore exceptions follow the unchanged finding until withdrawn", "[compliance_store][accept]") {
    ComplianceStore store(":memory:");
    REQUIRE(store.init().hasValue());
    const auto run = [&](const std::string& id, const std::string& detail) {
        REQUIRE(store.startRun(RunRecord{id, "HR_API", "TARGET_SYSTEM", size_t{9}, size_t{9}}).hasValue());
        REQUIRE(store.logViolation(ViolationRecord{"A", ViolationType::OrphanAccount, Severity::High, "", detail}, id, "h").hasValue());
        REQUIRE(store.completeRun(id, RunStatus::Success).hasValue());
        return store.queryFindings(id, 1, 0).value()[0].findingId;
    };
    const int finding = run("ONE", "Service account");
    REQUIRE(store.countUnaccepted("ONE", Severity::Critical).value() == 0); // below the threshold
    REQUIRE(store.countUnaccepted("ONE", Severity::High).value() == 1);

    for (const char* bad : {"2020-01-01", "2999-02-30", "tomorrow", "now", ""}) {
        INFO(bad);
        REQUIRE(store.acceptFinding(finding, "reviewer", "known", bad).error().code == "VALIDATION");
    }
    REQUIRE(store.acceptFinding(finding, " ", "known", "2999-01-01").error().code == "VALIDATION");
    REQUIRE(store.acceptFinding(9999, "reviewer", "known", "2999-01-01").error().code == "FINDING_NOT_FOUND");
    REQUIRE(store.acceptFinding(finding, "reviewer", "known", "2999-01-01").hasValue());

    run("SAME", "Service account");
    REQUIRE(store.countUnaccepted("SAME", Severity::Low).value() == 0);
    REQUIRE(store.queryFindings("SAME", 1, 0).value()[0].acceptedBy == "reviewer");
    run("RENAMED", "Someone else");
    REQUIRE(store.countUnaccepted("RENAMED", Severity::Low).value() == 1);

    REQUIRE(store.acceptFinding(finding, "reviewer", "no longer needed", std::nullopt).hasValue());
    REQUIRE(store.countUnaccepted("SAME", Severity::Low).value() == 1);
}

TEST_CASE("ComplianceStore ignores expired exceptions and keeps them append-only", "[compliance_store][accept]") {
    auto dbPath = tempDb("exception_expiry");
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        REQUIRE(store.startRun(RunRecord{"R", "HR_API", "TARGET_SYSTEM", size_t{1}, size_t{1}}).hasValue());
        REQUIRE(store.logViolation(ViolationRecord{"A", ViolationType::OrphanAccount, Severity::High, "", "N"}, "R", "h").hasValue());
        REQUIRE(store.completeRun("R", RunStatus::Success).hasValue());
    }
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "INSERT INTO accepted_exceptions(finding_id,user_id,violation_type,detail,accepted_by,reason,expires_on)"
                             " VALUES(1,'A','ORPHAN_ACCOUNT','N','r','x',date('now','-1 day'));", nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "UPDATE accepted_exceptions SET expires_on='2999-01-01';", nullptr, nullptr, nullptr) == SQLITE_CONSTRAINT);
    REQUIRE(sqlite3_exec(db, "DELETE FROM accepted_exceptions;", nullptr, nullptr, nullptr) == SQLITE_CONSTRAINT);
    sqlite3_close(db);
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.openReadOnly().hasValue());
        REQUIRE(store.countUnaccepted("R", Severity::Low).value() == 1);
        REQUIRE(store.queryFindings("R", 1, 0).value()[0].acceptedUntil.empty());
    }
    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
}
