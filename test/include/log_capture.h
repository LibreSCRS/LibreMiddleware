// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

// The log lines a test's code writes, for tests that assert a warning was
// given: a verdict that changes nothing a caller can read is only visible
// there.

#include <LibreSCRS/Logging.h>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::TestSupport {

/// The log lines written while it lives.
struct LogCapture
{
    explicit LogCapture(const char* category = "test")
    {
        LibreSCRS::log::init([this](LibreSCRS::log::Level, std::string_view line) { lines.emplace_back(line); },
                             category);
    }
    ~LogCapture()
    {
        LibreSCRS::log::resetForTest();
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;

    [[nodiscard]] bool mentions(std::string_view text) const
    {
        return std::any_of(lines.begin(), lines.end(),
                           [text](const std::string& line) { return line.find(text) != std::string::npos; });
    }

    std::vector<std::string> lines;
};

} // namespace LibreSCRS::TestSupport
