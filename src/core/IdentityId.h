#pragma once

#include <string>
#include <string_view>

inline std::string_view trimWhitespace(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

// IDs are opaque ASCII identifiers. Trim surrounding ASCII whitespace and,
// unless explicitly configured otherwise, fold ASCII letters to upper case.
inline std::string normalizeIdentityId(std::string_view id, bool caseSensitive = false) {
    std::string normalized(trimWhitespace(id));
    if (!caseSensitive) {
        for (char& c : normalized) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return normalized;
}
