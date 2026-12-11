#pragma once

#include <chrono>

// Compare in whole hours first so an arbitrarily large configured hour limit
// is never converted to a finer clock duration that could overflow.
template <class Duration>
constexpr bool exceedsFreshnessLimit(Duration age, std::chrono::hours maxAge) {
    const auto wholeHours = std::chrono::duration_cast<std::chrono::hours>(age);
    return wholeHours > maxAge || (wholeHours == maxAge && age > wholeHours);
}
