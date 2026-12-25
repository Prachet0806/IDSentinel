#include "SourceValidator.h"
#include <spdlog/spdlog.h>

SourceValidator::SourceValidator(const SourceValidationConfig& config)
    : config_(config) {}

Result<SourceValidationResult> SourceValidator::validate( // NOLINT(readability-function-cognitive-complexity): sequential fail-closed checks, each returns/appends independently
    const std::unordered_map<std::string, Identity>& identities,
    const std::string& sourceName,
    size_t totalRows, // NOLINT(bugprone-easily-swappable-parameters): named row counts follow CSVParseResult order
    size_t malformedRows,
    size_t duplicateRows
) const {
    SourceValidationResult result;
    result.totalRows = totalRows > 0 ? totalRows : identities.size();
    result.validRows = identities.size();
    result.malformedRows = malformedRows;
    result.duplicateRows = duplicateRows;

    if (identities.empty()) {
        if (!config_.allowEmpty) {
            result.errors.push_back(sourceName + " source is empty");
            return Result<SourceValidationResult>::err(Error{ "VALIDATION_EMPTY", result.errors[0] });
        }
        result.warnings.push_back(sourceName + " source is empty (allowed by config)");
        return Result<SourceValidationResult>::ok(result);
    }

    // Check duplicate threshold
    if (config_.maxDuplicateRows > 0 && duplicateRows > config_.maxDuplicateRows) {
        result.errors.push_back(
            sourceName + " source has " + std::to_string(duplicateRows) +
            " duplicate IDs (max allowed: " + std::to_string(config_.maxDuplicateRows) + ")"
        );
    } else if (config_.maxDuplicateRows == 0 && duplicateRows > 0) {
        result.errors.push_back(
            sourceName + " source has " + std::to_string(duplicateRows) +
            " duplicate IDs (duplicates not allowed)"
        );
    }

    // Check malformed ratio
    if (result.totalRows > 0) {
        constexpr double kPercentScale = 100.0; // NOLINT(readability-magic-numbers): ratio to percent
        // NOLINTNEXTLINE(clang-diagnostic-implicit-int-float-conversion): row counts are well below 2^53, exactly representable as double
        double malformedRatio = static_cast<double>(malformedRows) / static_cast<double>(result.totalRows);
        if (malformedRatio > config_.maxMalformedRatio) {
            result.errors.push_back(
                sourceName + " source has " + std::to_string(malformedRows) +
                " malformed rows out of " + std::to_string(result.totalRows) +
                " (" + std::to_string(static_cast<int>(malformedRatio * kPercentScale)) + "% > " +
                std::to_string(static_cast<int>(config_.maxMalformedRatio * kPercentScale)) + "% allowed)"
            );
        }
    }

    if (config_.minExpectedSize && identities.size() < *config_.minExpectedSize) {
        result.warnings.push_back(
            sourceName + " size " + std::to_string(identities.size()) +
            " below minimum expected " + std::to_string(*config_.minExpectedSize)
        );
    }
    if (config_.maxExpectedSize && identities.size() > *config_.maxExpectedSize) {
        result.warnings.push_back(
            sourceName + " size " + std::to_string(identities.size()) +
            " exceeds maximum expected " + std::to_string(*config_.maxExpectedSize)
        );
    }

    for (const auto& [id, identity] : identities) {
        if (id.empty()) {
            result.errors.push_back("Empty identity ID found in " + sourceName);
        }
        if (identity.name.empty()) {
            std::string warning = "Empty name for ID ";
            warning += id;
            warning += " in ";
            warning += sourceName;
            result.warnings.push_back(std::move(warning));
        }
    }

    if (!result.errors.empty()) {
        return Result<SourceValidationResult>::err(Error{ "VALIDATION_FAILED", result.errors[0] });
    }

    SPDLOG_DEBUG("Source validation passed for {}: {} identities", sourceName, identities.size());
    return Result<SourceValidationResult>::ok(result);
}
