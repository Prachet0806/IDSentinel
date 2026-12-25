#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_approx.hpp>
#include <parsers/CSVParser.h>
#include <core/Identity.h>
#include <sstream>
#include <fstream>
#include <filesystem>

TEST_CASE("CSVParser::parse - basic parsing", "[csv]") {
    std::string csv = "101,Alice Engineer,Engineering\n102,Bob Salesman,Sales\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 2);
    REQUIRE(parseResult.identities["101"].name == "Alice Engineer");
    REQUIRE(parseResult.identities["101"].department == "Engineering");
    REQUIRE(parseResult.identities["102"].name == "Bob Salesman");
    REQUIRE(parseResult.identities["102"].department == "Sales");
    REQUIRE(parseResult.totalRows == 2);
    REQUIRE(parseResult.validRows == 2);
    REQUIRE(parseResult.malformedRows == 0);
    REQUIRE(parseResult.duplicateRows == 0);
}

TEST_CASE("CSVParser::parse - header line skipped", "[csv]") {
    std::string csv = "id,name,department\n101,Alice,Engineering\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 1);
    REQUIRE(parseResult.identities["101"].name == "Alice");
    REQUIRE(parseResult.totalRows == 1);
    REQUIRE(parseResult.validRows == 1);
}

TEST_CASE("CSVParser::parse - quoted fields", "[csv]") {
    std::string csv = "101,\"Alice, Jr.\",Engineering\n102,\"Bob \"\"The Boss\"\"\",Sales\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 2);
    REQUIRE(parseResult.identities["101"].name == "Alice, Jr.");
    REQUIRE(parseResult.identities["102"].name == "Bob \"The Boss\"");
}

TEST_CASE("CSVParser rejects invalid UTF-8 and unfinished quotes", "[csv]") {
    std::string invalid = "101,Alice,Engineering\n102,";
    invalid.push_back(static_cast<char>(0xC0));
    invalid.push_back(static_cast<char>(0xAF));
    invalid += ",Sales\n";
    auto encoding = CSVParser::parse(invalid);
    REQUIRE(encoding.hasError());
    REQUIRE(encoding.error().code == "CSV_ENCODING");

    auto quotes = CSVParser::parse("101,\"unfinished,Engineering\n");
    REQUIRE(quotes.hasError());
    REQUIRE(quotes.error().code == "CSV_QUOTES");
}

TEST_CASE("CSVParser reads quoted fields across physical lines", "[csv]") {
    auto result = CSVParser::parse("id,name,department\n101,\"Alice\nEngineer\",Engineering\n");
    REQUIRE(result.hasValue());
    REQUIRE(result.value().identities.at("101").name == "Alice\nEngineer");
}

TEST_CASE("CSVParser::parse - empty lines skipped", "[csv]") {
    std::string csv = "\n101,Alice,Engineering\n\n102,Bob,Sales\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 2);
}

TEST_CASE("CSVParser::parse - duplicate IDs tracked", "[csv]") {
    std::string csv = "101,Alice,Engineering\n101,Bob,Sales\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 1);
    // First occurrence wins; duplicates are counted and rejected at validation
    REQUIRE(parseResult.identities["101"].name == "Alice");
    REQUIRE(parseResult.totalRows == 2);
    REQUIRE(parseResult.validRows == 1);
    REQUIRE(parseResult.duplicateRows == 1);
}

TEST_CASE("CSVParser normalizes IDs before duplicate detection", "[csv]") {
    auto result = CSVParser::parse(" E123 ,Alice,IT\ne123 ,Bob,HR\n");
    REQUIRE(result.hasValue());
    REQUIRE(result.value().identities.size() == 1);
    REQUIRE(result.value().identities.at("E123").id == "E123");
    REQUIRE(result.value().duplicateRows == 1);

    auto caseSensitive = CSVParser::parse(" E123 ,Alice,IT\ne123 ,Bob,HR\n", true);
    REQUIRE(caseSensitive.hasValue());
    REQUIRE(caseSensitive.value().identities.size() == 2);
    REQUIRE(caseSensitive.value().identities.contains("E123"));
    REQUIRE(caseSensitive.value().identities.contains("e123"));
}

TEST_CASE("CSVParser trims names and departments like IDs", "[csv]") {
    auto result = CSVParser::parse("101, Alice Engineer ,\tIT \n");
    REQUIRE(result.hasValue());
    REQUIRE(result.value().identities.at("101").name == "Alice Engineer");
    REQUIRE(result.value().identities.at("101").department == "IT");
}

TEST_CASE("CSVParser::parse - malformed rows tracked", "[csv]") {
    std::string csv = "101,Alice,Engineering\n102,Bob\n103,Charlie,Marketing,Extra\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 1);
    REQUIRE(parseResult.totalRows == 3);
    REQUIRE(parseResult.validRows == 1);
    REQUIRE(parseResult.malformedRows == 2);
    REQUIRE(parseResult.duplicateRows == 0);
    REQUIRE(parseResult.quarantinedRows.size() == 2);
    REQUIRE(parseResult.quarantinedRows[0].rowNumber == 2);
    REQUIRE(parseResult.quarantinedRows[0].id == "102");
    REQUIRE(parseResult.quarantinedRows[1].id == "103");
}

TEST_CASE("CSVParser identifies quarantined IDs with reordered headers", "[csv]") {
    auto result = CSVParser::parse("id,department,name\nE123,IT,Alice\ne124 ,IT\n");
    REQUIRE(result.hasValue());
    REQUIRE(result.value().quarantinedRows.size() == 1);
    REQUIRE(result.value().quarantinedRows[0].id == "E124");

    auto shortRow = CSVParser::parse("department,name,id\nIT,Alice,E123\nIT,Bob\n");
    REQUIRE(shortRow.hasValue());
    REQUIRE_FALSE(shortRow.value().quarantinedRows[0].id);

    auto blankId = CSVParser::parse("department,name,id\nIT,Alice,E123\nIT,Bob, \n");
    REQUIRE(blankId.hasValue());
    REQUIRE_FALSE(blankId.value().quarantinedRows[0].id);
}

TEST_CASE("CSVParser::parse - reordered header maps by name", "[csv]") {
    std::string csv = "department,name,id\nEngineering,Alice,101\nSales,Bob,102\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 2);
    REQUIRE(parseResult.identities["101"].name == "Alice");
    REQUIRE(parseResult.identities["101"].department == "Engineering");
    REQUIRE(parseResult.identities["102"].name == "Bob");
    REQUIRE(parseResult.identities["102"].department == "Sales");
    REQUIRE(parseResult.totalRows == 2);
    REQUIRE(parseResult.validRows == 2);
    REQUIRE(parseResult.malformedRows == 0);
}

TEST_CASE("CSVParser::parse - header missing required column fails", "[csv]") {
    std::string csv = "id,name\n101,Alice\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasError());
    REQUIRE(result.error().code == "VALIDATION_SCHEMA");
}

TEST_CASE("CSVParser::parse - case-insensitive header", "[csv]") {
    std::string csv = "ID,Name,Department\n101,Alice,Engineering\n";
    auto result = CSVParser::parse(csv);
    REQUIRE(result.hasValue());
    REQUIRE(result.value().identities.size() == 1);
    REQUIRE(result.value().identities["101"].name == "Alice");
}

TEST_CASE("CSVParser::parseFile - streams from disk", "[csv]") {
    auto path = std::filesystem::temp_directory_path() / "idsentinel_test_parse.csv";
    {
        std::ofstream f(path);
        f << "department,name,id\nEngineering,Alice,101\nSales,Bob,102\n";
    }
    auto result = CSVParser::parseFile(path);
    REQUIRE(result.hasValue());
    auto parseResult = result.value();
    REQUIRE(parseResult.identities.size() == 2);
    REQUIRE(parseResult.identities["101"].department == "Engineering");
    REQUIRE(parseResult.totalRows == 2);
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST_CASE("CSVParser::parseFile - missing file returns error", "[csv]") {
    auto result = CSVParser::parseFile(std::filesystem::temp_directory_path() / "idsentinel_nope.csv");
    REQUIRE(result.hasError());
    REQUIRE(result.error().code == "FILE_OPEN");
}

TEST_CASE("CSVParser rejects a header with a renamed column", "[csv]") {
    auto renamed = CSVParser::parse("full_name,employee_id,department\nAlice,101,IT\n");
    REQUIRE(renamed.hasError());
    REQUIRE(renamed.error().code == "VALIDATION_SCHEMA");

    // No known name at all: only callers that require a header can tell.
    auto unknown = CSVParser::parse("emp_no,full_name,dept\n101,Alice,IT\n", false, true);
    REQUIRE(unknown.hasError());
    REQUIRE(unknown.error().code == "VALIDATION_SCHEMA");
    REQUIRE(CSVParser::parse("id,name,department\n101,Alice,IT\n", false, true).hasValue());
}

TEST_CASE("CSVParser rejects misplaced quotes instead of swallowing rows", "[csv]") {
    auto stray = CSVParser::parse("101,Bob \"Rock,IT\n102,C,IT\n103,Al\" ,IT\n");
    REQUIRE(stray.hasError());
    REQUIRE(stray.error().code == "CSV_QUOTES");
    REQUIRE(CSVParser::parse("101,\"Bob\" Rock,IT\n").hasError());
    REQUIRE(CSVParser::parse("101,\"Bob,IT\n102,\"C\",IT\n").hasError());
}

TEST_CASE("CSVParser quarantines rows with extra columns", "[csv]") {
    auto idFirst = CSVParser::parse("id,name,department\n101,Smith, John,IT\n102,Bob,IT\n");
    REQUIRE(idFirst.hasValue());
    REQUIRE(idFirst.value().identities.size() == 1);
    REQUIRE(idFirst.value().quarantinedRows.at(0).id == "101");

    // The stray comma shifted the ID column, so the ID is unknown.
    auto idLater = CSVParser::parse("name,id,department\nSmith, John,101,IT\n");
    REQUIRE(idLater.hasValue());
    REQUIRE_FALSE(idLater.value().quarantinedRows.at(0).id);

    auto wide = CSVParser::parse("id,name,department,email\n101,Alice,IT,a@example.com\n");
    REQUIRE(wide.hasValue());
    REQUIRE(wide.value().malformedRows == 0);
}

TEST_CASE("CSVParser accepts CRLF files with blank lines", "[csv]") {
    auto result = CSVParser::parse("id,name,department\r\n101,Alice,IT\r\n102,Bob,\"IT\"\r\n\r\n");
    REQUIRE(result.hasValue());
    REQUIRE(result.value().identities.size() == 2);
    REQUIRE(result.value().identities.at("102").department == "IT");
    REQUIRE(result.value().malformedRows == 0);
}
