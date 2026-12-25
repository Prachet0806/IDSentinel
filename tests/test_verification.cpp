#include <catch2/catch_test_macros.hpp>
#include <cli/CLI.h>
#include <core/Reconciler.h>
#include <persistence/ComplianceStore.h>
#include <sqlite3.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <unordered_map>

TEST_CASE("Signed verification rejects deletion of every finding", "[verification]") {
    constexpr const char* key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciBzaWduaW5nIT0=";
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_verify_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto dbPath = directory / "ledger.db";
    const auto configPath = directory / "config.toml";
    std::string runId;
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.openForWrite().hasValue());
        Reconciler reconciler(&store, key);
        std::unordered_map<std::string, Identity> hr{{"101", {"101", "Alice", "IT"}}};
        std::unordered_map<std::string, Identity> target{{"101", {"101", "Alice", "IT"}},
                                                          {"999", {"999", "Extra", "IT"}}};
        auto result = reconciler.runReconciliation(hr, target);
        REQUIRE(result.hasValue());
        REQUIRE(result.value().success);
        runId = result.value().runId;
    }
    {
        std::ofstream config(configPath);
        config << "[database]\npath = \"" << dbPath.generic_string() << "\"\n"
               << "[security]\nhmac_key = \"" << key << "\"\n";
    }
    CLIOptions options;
    options.configPath = configPath;
    options.verifyRunId = runId;
    REQUIRE(runVerify(options) == 0);

    const auto wrongKeyConfig = directory / "wrong_key.toml";
    {
        std::ofstream config(wrongKeyConfig);
        config << "[database]\npath = \"ledger.db\"\n"
               << "[security]\nhmac_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n";
    }
    options.configPath = wrongKeyConfig;
    REQUIRE(runVerify(options) == 1);
    options.configPath = configPath;

    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    const auto exec = [&](const char* sql) { return sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK; };

    // The source and the finding detail are signed too.
    REQUIRE(exec("UPDATE recon_runs SET source_system='LOCAL_FALLBACK';"));
    REQUIRE(runVerify(options) == 1);
    REQUIRE(exec("UPDATE recon_runs SET source_system='HR_API';"));
    REQUIRE(runVerify(options) == 0);
    REQUIRE(exec("DROP TRIGGER trg_evidence_no_update; UPDATE finding_evidence SET detail='Nobody';"));
    REQUIRE(runVerify(options) == 1);
    REQUIRE(exec("UPDATE finding_evidence SET detail='Extra';"));
    REQUIRE(runVerify(options) == 0);

    // Simulate an administrator changing the detection timestamp after
    // removing the guard. The HMAC must cover that immutable evidence field.
    REQUIRE(sqlite3_exec(db, "UPDATE finding_evidence SET detected_at='2000-01-01T00:00:00Z';",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(runVerify(options) == 1);

    // Removing every finding must also fail, including a false clean run.
    REQUIRE(sqlite3_exec(db, "DROP TRIGGER trg_evidence_no_delete;"
                             "DELETE FROM finding_evidence;", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
    REQUIRE(runVerify(options) == 1);

    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("Runs sealed before schema v4 still verify", "[verification]") {
    constexpr const char* key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciBzaWduaW5nIT0=";
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_verify_v2_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto dbPath = directory / "ledger.db";
    const std::string detectedAt = "2026-01-01T00:00:00Z";
    std::string signature;
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.openForWrite().hasValue());
        REQUIRE(store.startRun(RunRecord{"OLD", "HR_API", "TARGET_SYSTEM"}).hasValue());
        const Reconciler signer(nullptr, key);
        const auto hash = signer.findingSignature("OLD", "999", ViolationType::OrphanAccount, Severity::Critical, detectedAt);
        REQUIRE(store.logViolation(ViolationRecord{"999", ViolationType::OrphanAccount, Severity::Critical, detectedAt},
                                   "OLD", hash).hasValue());
        signature = signer.manifestSignature("OLD", {hash});
        REQUIRE(store.completeRun("OLD", RunStatus::Success).hasValue());
    }
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(dbPath.string().c_str(), &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, ("INSERT INTO run_manifests VALUES('OLD',2,1,'" + signature + "');").c_str(),
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    {
        std::ofstream config(directory / "config.toml");
        config << "[database]\npath = \"ledger.db\"\n[security]\nhmac_key = \"" << key << "\"\n";
    }
    CLIOptions options;
    options.configPath = directory / "config.toml";
    options.verifyRunId = "OLD";
    REQUIRE(runVerify(options) == 0);

    // Old signatures cannot vouch for a detail, so adding one must fail.
    REQUIRE(sqlite3_exec(db, "DROP TRIGGER trg_evidence_no_update; UPDATE finding_evidence SET detail='forged';",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    REQUIRE(runVerify(options) == 1);
    sqlite3_close(db);
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("Signed verification accepts a clean empty run and rejects an unsigned run", "[verification]") {
    constexpr const char* key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciBzaWduaW5nIT0=";
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_verify_empty_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto dbPath = directory / "ledger.db";
    const auto configPath = directory / "config.toml";
    std::string signedRunId;
    std::string unsignedRunId;
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.openForWrite().hasValue());
        const std::unordered_map<std::string, Identity> identical{{"101", {"101", "Alice", "IT"}}};
        Reconciler signedReconciler(&store, key);
        auto signedResult = signedReconciler.runReconciliation(identical, identical);
        REQUIRE(signedResult.hasValue());
        REQUIRE(signedResult.value().success);
        signedRunId = signedResult.value().runId;

        Reconciler unsignedReconciler(&store);
        auto unsignedResult = unsignedReconciler.runReconciliation(identical, identical);
        REQUIRE(unsignedResult.hasValue());
        REQUIRE(unsignedResult.value().success);
        unsignedRunId = unsignedResult.value().runId;
    }
    {
        std::ofstream config(configPath);
        config << "[database]\npath = \"" << dbPath.generic_string() << "\"\n"
               << "[security]\nhmac_key = \"" << key << "\"\n";
    }
    CLIOptions options;
    options.configPath = configPath;
    options.verifyRunId = signedRunId;
    REQUIRE(runVerify(options) == 0);
    options.verifyRunId = unsignedRunId;
    REQUIRE(runVerify(options) == 1);

    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}
