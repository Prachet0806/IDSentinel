#pragma once

#include <string>
#include <string_view>

// IDs are opaque ASCII identifiers. Trim surrounding ASCII whitespace and,
// unless explicitly configured otherwise, fold ASCII letters to upper case.
inline std::string normalizeIdentityId(std::string_view id, bool caseSensitive = false) {
    const auto whitespace = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!id.empty() && whitespace(id.front())) id.remove_prefix(1);
    while (!id.empty() && whitespace(id.back())) id.remove_suffix(1);

    std::string normalized(id);
    if (!caseSensitive) {
        for (char& c : normalized) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return normalized;
}
