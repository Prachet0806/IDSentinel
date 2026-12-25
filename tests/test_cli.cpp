#include <catch2/catch_test_macros.hpp>
#include <cli/CLI.h>
#include <filesystem>
#include <fstream>
#include <vector>
#include <string>
#include <sstream>
#include <iostream>
#include <chrono>
#include <connectors/NetworkConnector.h>
#include <persistence/ComplianceStore.h>

namespace {
Result<CLIOptions> runParse(std::vector<std::string> args) {
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (auto& a : args) argv.push_back(a.data());
    return parseCLI(static_cast<int>(argv.size()), argv.data());
}
}

TEST_CASE("CLI - no subcommand defaults to reconcile", "[cli]") {
    auto result = runParse({"idsentinel"});
    REQUIRE(result.hasValue());
    REQUIRE(result.value().command == CLIOptions::Command::Reconcile);
    REQUIRE(result.value().dryRun == false);
}

TEST_CASE("CLI - reconcile flags", "[cli]") {
    auto result = runParse({"idsentinel", "reconcile", "--dry-run", "--allow-empty-target"});
    REQUIRE(result.hasValue());
    REQUIRE(result.value().command == CLIOptions::Command::Reconcile);
    REQUIRE(result.value().dryRun == true);
    REQUIRE(result.value().allowEmptyTarget == true);
}

TEST_CASE("CLI - config path is honored before and after the subcommand", "[cli]") {
    const auto before = runParse({"idsentinel", "--config", "prod.toml", "verify", "--run-id", "RUN_1"});
    REQUIRE(before.hasValue());
    REQUIRE(before.value().configPath == std::filesystem::path("prod.toml"));
    const auto after = runParse({"idsentinel", "verify", "--run-id", "RUN_1", "--config", "prod.toml"});
    REQUIRE(after.hasValue());
    REQUIRE(after.value().configPath == std::filesystem::path("prod.toml"));
    REQUIRE(runParse({"idsentinel", "--config", "prod.toml"}).value().configPath == std::filesystem::path("prod.toml"));
    // Secrets do not belong on the command line.
    REQUIRE(runParse({"idsentinel", "verify", "--run-id", "RUN_1", "--hmac-key", "x"}).hasError());
}

TEST_CASE("CLI - inspect requires run-id", "[cli]") {
    auto missing = runParse({"idsentinel", "inspect"});
    REQUIRE(missing.hasError());

    auto ok = runParse({"idsentinel", "inspect", "--run-id", "RUN_1"});
    REQUIRE(ok.hasValue());
    REQUIRE(ok.value().command == CLIOptions::Command::Inspect);
    REQUIRE(ok.value().runId == "RUN_1");
    REQUIRE(ok.value().inspectFormat == "table");
    REQUIRE(ok.value().inspectLimit == 100);
    REQUIRE(ok.value().inspectOffset == 0);
}

TEST_CASE("CLI - inspect format and pagination", "[cli]") {
    auto result = runParse({"idsentinel", "inspect", "--run-id", "RUN_1",
                            "--format", "json", "--limit", "25", "--offset", "50"});
    REQUIRE(result.hasValue());
    REQUIRE(result.value().inspectFormat == "json");
    REQUIRE(result.value().inspectLimit == 25);
    REQUIRE(result.value().inspectOffset == 50);
}

TEST_CASE("CLI - inspect rejects bad format", "[cli]") {
    auto result = runParse({"idsentinel", "inspect", "--run-id", "RUN_1", "--format", "xml"});
    REQUIRE(result.hasError());
}

TEST_CASE("CLI - config and keygen subcommands", "[cli]") {
    auto cfg = runParse({"idsentinel", "config", "--validate"});
    REQUIRE(cfg.hasValue());
    REQUIRE(cfg.value().command == CLIOptions::Command::Config);
    REQUIRE(cfg.value().validateOnly == true);

    auto keygen = runParse({"idsentinel", "keygen", "--format", "hex"});
    REQUIRE(keygen.hasValue());
    REQUIRE(keygen.value().command == CLIOptions::Command::Keygen);
    REQUIRE(keygen.value().keyFormat == "hex");
}

TEST_CASE("CLI - close requires finding, actor and reason", "[cli]") {
    REQUIRE(runParse({"idsentinel", "close", "--finding-id", "12"}).hasError());
    auto parsed = runParse({"idsentinel", "close", "--finding-id", "12",
                            "--by", "reviewer", "--reason", "Verified false positive"});
    REQUIRE(parsed.hasValue());
    REQUIRE(parsed.value().command == CLIOptions::Command::Close);
    REQUIRE(parsed.value().findingId == 12);
    REQUIRE(parsed.value().closeActor == "reviewer");
    REQUIRE(parsed.value().closeReason == "Verified false positive");
}

TEST_CASE("CLI close updates status and rejects a second closure", "[cli][close]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_close_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto dbPath = directory / "ledger.db";
    const auto configPath = directory / "config.toml";
    int findingId = 0;
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        REQUIRE(store.startRun(RunRecord{"CLOSE_RUN", "HR_API", "TARGET_SYSTEM"}).hasValue());
        REQUIRE(store.logViolation(ViolationRecord{"E123", ViolationType::OrphanAccount, Severity::Critical},
                                   "CLOSE_RUN", "signed-hash").hasValue());
        REQUIRE(store.completeRun("CLOSE_RUN", RunStatus::Success).hasValue());
        findingId = store.queryFindings("CLOSE_RUN", 10, 0).value()[0].findingId;
    }
    { std::ofstream config(configPath); config << "[database]\npath = \"" << dbPath.generic_string() << "\"\n"; }
    CLIOptions options;
    options.configPath = configPath;
    options.findingId = findingId;
    options.closeActor = "reviewer";
    options.closeReason = "Confirmed false positive";
    REQUIRE(runClose(options) == 0);
    REQUIRE(runClose(options) == 1);
    {
        ComplianceStore reader(dbPath);
        REQUIRE(reader.openReadOnly().hasValue());
        auto findings = reader.queryFindings("CLOSE_RUN", 10, 0);
        REQUIRE(findings.hasValue());
        REQUIRE(findings.value()[0].status == FindingStatus::Closed);
        REQUIRE(findings.value()[0].closureReason == "Confirmed false positive");
    }
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("CLI - runConfig validates malformed config", "[cli]") {
    auto tmpDir = std::filesystem::temp_directory_path() / "idsentinel_test_cli_cfg";
    std::filesystem::create_directories(tmpDir);

    CLIOptions opts;
    opts.command = CLIOptions::Command::Config;
    opts.validateOnly = true;

    {
        auto badPath = tmpDir / "bad.toml";
        std::ofstream f(badPath);
        f << "[network\nthis is not valid toml = = =\n";
        f.close();
        opts.configPath = badPath;
        REQUIRE(runConfig(opts) == 1);
    }

    {
        auto goodPath = tmpDir / "good.toml";
        std::ofstream f(goodPath);
        f << "[network]\nhr_feed_url = \"https://test.example.com/feed\"\n";
        f.close();
        opts.configPath = goodPath;
        REQUIRE(runConfig(opts) == 0);
    }

    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
}

TEST_CASE("CLI - runKeygen produces output-shaped exit code", "[cli]") {
    CLIOptions opts;
    opts.command = CLIOptions::Command::Keygen;
    opts.keyBits = 256;
    opts.keyFormat = "base64";
    std::ostringstream captured;
    auto* original = std::cout.rdbuf(captured.rdbuf());
    REQUIRE(runKeygen(opts) == 0);
    std::cout.rdbuf(original);
    REQUIRE(captured.str().size() == 45); // 44 Base64 chars and newline.
    opts.keyFormat = "hex";
    captured.str("");
    original = std::cout.rdbuf(captured.rdbuf());
    REQUIRE(runKeygen(opts) == 0);
    std::cout.rdbuf(original);
    REQUIRE(captured.str().size() == 65); // 64 hex chars and newline.
}

TEST_CASE("CLI dry run creates no database or log directories", "[cli][dry-run]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_dry_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto hrPath = directory / "hr.csv";
    const auto targetPath = directory / "target.csv";
    const auto configPath = directory / "config.toml";
    { std::ofstream hr(hrPath); hr << "101,Alice,IT\n"; }
    { std::ofstream target(targetPath); target << "101,Alice,IT\n"; }
    {
        std::ofstream config(configPath);
        config << "[network]\nhr_feed_url = \"https://127.0.0.1:1/feed.csv\"\n"
               << "timeout_seconds = 1\nmax_retries = 0\n"
               << "[database]\npath = \"" << (directory / "new_db" / "ledger.db").generic_string() << "\"\n"
               << "[source]\nhr_fallback_path = \"" << hrPath.generic_string() << "\"\n"
               << "target_path = \"" << targetPath.generic_string() << "\"\n"
               << "[logging]\nfile = \"" << (directory / "new_logs" / "audit.log").generic_string() << "\"\n";
    }
    CurlGlobal curl;
    CLIOptions options;
    options.configPath = configPath;
    options.dryRun = true;
    REQUIRE(runReconcile(options) == 1);
    options.allowLocalFallback = true;
    REQUIRE(runReconcile(options) == 0);
    REQUIRE_FALSE(std::filesystem::exists(directory / "new_db"));
    REQUIRE_FALSE(std::filesystem::exists(directory / "new_logs"));
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("CLI refuses to classify accounts when an HR row has no ID", "[cli][csv]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_unknown_id_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto hrPath = directory / "hr.csv";
    const auto targetPath = directory / "target.csv";
    const auto configPath = directory / "config.toml";
    {
        std::ofstream hr(hrPath);
        std::ofstream target(targetPath);
        for (int i = 0; i < 19; ++i) {
            const std::string row = "E" + std::to_string(i) + ",Employee,IT\n";
            hr << row;
            target << row;
        }
        hr << ",Unknown,IT\n";
    }
    {
        std::ofstream config(configPath);
        config << "[network]\nhr_feed_url = \"https://127.0.0.1:1/feed.csv\"\n"
               << "timeout_seconds = 1\nmax_retries = 0\n"
               << "[source]\nhr_fallback_path = \"" << hrPath.generic_string() << "\"\n"
               << "target_path = \"" << targetPath.generic_string() << "\"\n";
    }
    CurlGlobal curl;
    CLIOptions options;
    options.configPath = configPath;
    options.dryRun = true;
    options.allowLocalFallback = true;
    REQUIRE(runReconcile(options) == 1);
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("CLI rejects an HR feed below 80 percent of the previous successful run", "[cli][size]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_size_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto dbPath = directory / "ledger.db";
    const auto hrPath = directory / "hr.csv";
    const auto targetPath = directory / "target.csv";
    const auto configPath = directory / "config.toml";
    {
        ComplianceStore store(dbPath);
        REQUIRE(store.init().hasValue());
        REQUIRE(store.startRun(RunRecord{"BASELINE", "HR_API", "TARGET_SYSTEM", size_t{100}}).hasValue());
        REQUIRE(store.completeRun("BASELINE", RunStatus::Success).hasValue());
    }
    const auto writeFeed = [&](int count) {
        std::ofstream hr(hrPath);
        std::ofstream target(targetPath);
        for (int i = 0; i < count; ++i) {
            const std::string row = "E" + std::to_string(i) + ",Employee,IT\n";
            hr << row;
            target << row;
        }
    };
    {
        std::ofstream config(configPath);
        config << "[network]\nhr_feed_url = \"https://127.0.0.1:1/feed.csv\"\n"
               << "timeout_seconds = 1\nmax_retries = 0\n"
               << "[database]\npath = \"" << dbPath.generic_string() << "\"\n"
               << "[source]\nhr_fallback_path = \"" << hrPath.generic_string() << "\"\n"
               << "target_path = \"" << targetPath.generic_string() << "\"\n"
               << "min_hr_size_percent = 80\n";
    }
    CurlGlobal curl;
    CLIOptions options;
    options.configPath = configPath;
    options.dryRun = true;
    options.allowLocalFallback = true;
    writeFeed(50);
    REQUIRE(runReconcile(options) == 1);
    writeFeed(80);
    REQUIRE(runReconcile(options) == 0);
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("CLI records the fallback source and rejects a truncated target", "[cli][size]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_target_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto writeRows = [&](const char* name, int count) {
        std::ofstream out(directory / name);
        for (int i = 0; i < count; ++i) out << "E" << i << ",Employee,IT\n";
    };
    {
        std::ofstream config(directory / "config.toml");
        config << "[network]\nhr_feed_url = \"https://127.0.0.1:1/feed.csv\"\n"
               << "timeout_seconds = 1\nmax_retries = 0\n"
               << "[database]\npath = \"ledger.db\"\n"
               << "[source]\nhr_fallback_path = \"hr.csv\"\ntarget_path = \"target.csv\"\n"
               << "[logging]\nlevel = \"error\"\n"
               << "[security]\nhmac_key = \"dGhpcyBpcyBhIHRlc3Qga2V5IGZvciBzaWduaW5nIT0=\"\n";
    }
    CurlGlobal curl;
    CLIOptions options;
    options.configPath = directory / "config.toml";
    options.allowLocalFallback = true;
    writeRows("hr.csv", 100);
    writeRows("target.csv", 100);
    std::ostringstream captured;
    auto* original = std::cout.rdbuf(captured.rdbuf());
    const int first = runReconcile(options);
    std::cout.rdbuf(original);
    REQUIRE(first == 0);

    // The run ID is printed even though logging is limited to errors.
    const std::string text = captured.str();
    const auto start = text.find("RUN_");
    REQUIRE(start != std::string::npos);
    const std::string runId = text.substr(start, text.find('\n', start) - start);
    {
        ComplianceStore reader(directory / "ledger.db");
        REQUIRE(reader.openReadOnly().hasValue());
        auto run = reader.getRun(runId);
        REQUIRE(run.hasValue());
        REQUIRE(run.value().sourceSystem == "LOCAL_FALLBACK");
        REQUIRE(run.value().targetIdentityCount == 100);
    }

    writeRows("target.csv", 79);
    REQUIRE(runReconcile(options) == 1);
    writeRows("target.csv", 80);
    REQUIRE(runReconcile(options) == 0);
    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}

TEST_CASE("CLI rejects a local source older than the exact freshness limit", "[cli][freshness]") {
    const auto directory = std::filesystem::temp_directory_path() /
        ("idsentinel_freshness_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(directory);
    const auto hrPath = directory / "hr.csv";
    const auto targetPath = directory / "target.csv";
    const auto configPath = directory / "config.toml";
    { std::ofstream hr(hrPath); hr << "101,Alice,IT\n"; }
    { std::ofstream target(targetPath); target << "101,Alice,IT\n"; }
    {
        std::ofstream config(configPath);
        config << "[network]\nhr_feed_url = \"https://127.0.0.1:1/feed.csv\"\n"
               << "timeout_seconds = 1\nmax_retries = 0\n"
               << "[source]\nhr_fallback_path = \"" << hrPath.generic_string() << "\"\n"
               << "target_path = \"" << targetPath.generic_string() << "\"\n"
               << "max_file_age_hours = 1\n";
    }
    std::filesystem::last_write_time(hrPath,
        std::filesystem::file_time_type::clock::now() - std::chrono::minutes(90));

    CurlGlobal curl;
    CLIOptions options;
    options.configPath = configPath;
    options.dryRun = true;
    options.allowLocalFallback = true;
    REQUIRE(runReconcile(options) == 1);

    std::filesystem::last_write_time(hrPath,
        std::filesystem::file_time_type::clock::now() - std::chrono::minutes(30));
    REQUIRE(runReconcile(options) == 0);

    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
}
