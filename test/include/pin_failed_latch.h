// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include <gtest/gtest.h>

#include <atomic>

namespace LibreSCRS::Tests::E2E {

/// Set once a card refused a PIN, or its counter could not be vouched for: no
/// later case of the test binary presents one.
inline std::atomic<bool> g_pinFailed{false};

} // namespace LibreSCRS::Tests::E2E

#define SKIP_IF_PIN_FAILED()                                                                                           \
    do {                                                                                                               \
        if (::LibreSCRS::Tests::E2E::g_pinFailed.load(std::memory_order_relaxed))                                      \
            GTEST_SKIP() << "PIN previously failed in this suite; aborting to avoid lockout.";                         \
    } while (0)
