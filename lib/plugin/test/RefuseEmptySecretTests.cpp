// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The one rule for an empty secret: a call that carries one is answered
// before anything is sent, and the answer blames the value, not the card.

#include "empty_secret.h"

#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>

#include <gtest/gtest.h>

#include <optional>
#include <utility>

using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::Internal::refuseEmptySecret;
using Secret = LibreSCRS::Secure::String;

namespace {

void expectRefusal(const std::optional<LibreSCRS::Plugin::PINResult>& refused)
{
    ASSERT_TRUE(refused.has_value());
    EXPECT_EQ(refused->outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(refused->retriesLeft, std::nullopt);
    EXPECT_FALSE(refused->blocked);
}

} // namespace

TEST(RefuseEmptySecret, NoEmptyValueIsNotRefused)
{
    const Secret one{"1234"};
    const Secret other{"56789"};
    EXPECT_EQ(refuseEmptySecret({&one}), std::nullopt);
    EXPECT_EQ(refuseEmptySecret({&one, &other}), std::nullopt);
}

TEST(RefuseEmptySecret, AnyEmptyValueIsRefusedAsAnInvalidPin)
{
    const Secret value{"1234"};
    const Secret defaulted;
    const Secret emptied{""};
    expectRefusal(refuseEmptySecret({&defaulted}));
    expectRefusal(refuseEmptySecret({&emptied}));
    expectRefusal(refuseEmptySecret({&defaulted, &value}));
    expectRefusal(refuseEmptySecret({&value, &emptied}));
    expectRefusal(refuseEmptySecret({&defaulted, &emptied}));
}

// A value that was moved from holds nothing, and is refused like any other
// empty one.
TEST(RefuseEmptySecret, MovedFromValueIsRefused)
{
    Secret value{"1234"};
    const Secret taken{std::move(value)};
    expectRefusal(refuseEmptySecret({&value})); // NOLINT(bugprone-use-after-move): the state under test
    EXPECT_EQ(refuseEmptySecret({&taken}), std::nullopt);
}
