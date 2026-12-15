// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The guard a real-card case hands its PIN through (test/include/pin_guard.h),
// against a plugin that records every deposit: no card. What it must hold is
// that no PIN is deposited for a card whose retry counter nobody read.

#include <gtest/gtest.h>

#include "pin_guard.h"
#include "signing_stub_plugin.h"

#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <memory>
#include <optional>
#include <vector>

using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Tests::E2E::depositPinIfTriesKnown;
using LibreSCRS::Tests::E2E::g_pinFailed;
using LibreSCRS::Tests::E2E::knownPinTriesLeft;

namespace {

PinStatusEntry pinEntry(PinKind kind, std::uint8_t reference, std::optional<int> retriesLeft)
{
    PinStatusEntry entry;
    entry.label = "PIN";
    entry.kind = kind;
    entry.id.reference = reference;
    entry.retriesLeft = retriesLeft;
    return entry;
}

class PinGuard : public ::testing::Test
{
protected:
    void SetUp() override
    {
        g_pinFailed.store(false, std::memory_order_relaxed);
    }
    void TearDown() override
    {
        g_pinFailed.store(false, std::memory_order_relaxed);
    }

    // Whether the guard deposited the PIN; it must latch g_pinFailed exactly
    // when it did not.
    bool deposits(const std::vector<PinStatusEntry>& pins, const char* operatorCount)
    {
        LibreSCRS::TestSupport::SigningStubPlugin plugin;
        g_pinFailed.store(false, std::memory_order_relaxed);
        const bool said =
            depositPinIfTriesKnown(plugin, *session, pins, LibreSCRS::TestSupport::SigningStubPlugin::syntheticPin(),
                                   "not-a-real-pin", operatorCount);
        const bool deposited = plugin.count("pin:deposit") == 1;
        EXPECT_EQ(said, deposited) << "the answer and what reached the plugin disagree";
        EXPECT_EQ(plugin.events.size(), deposited ? 1U : 0U) << "nothing but one deposit may reach the plugin";
        EXPECT_EQ(g_pinFailed.load(std::memory_order_relaxed), !deposited);
        return deposited;
    }

    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session =
        LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Pin Guard Reader");
};

} // namespace

// A PIV card through OpenSC: the PIN is listed, its counter is not.
TEST_F(PinGuard, NoPinIsDepositedForACardWhoseCounterNobodyRead)
{
    const std::vector<PinStatusEntry> pins{pinEntry(PinKind::UserPin, 0x80, std::nullopt)};
    EXPECT_FALSE(deposits(pins, nullptr));
    EXPECT_FALSE(deposits(pins, ""));
    EXPECT_FALSE(deposits({pinEntry(PinKind::Unknown, 0x00, std::nullopt)}, nullptr)) << "a global PIN is a PIN";
    EXPECT_FALSE(deposits({}, nullptr)) << "a card that lists no PIN has no counter either";
}

TEST_F(PinGuard, ThePinIsDepositedWhenThePluginReportsAWholeCounter)
{
    EXPECT_TRUE(deposits({pinEntry(PinKind::UserPin, 0x01, 3)}, nullptr));
    EXPECT_TRUE(deposits({pinEntry(PinKind::UserPin, 0x01, 5)}, nullptr));
    EXPECT_FALSE(deposits({pinEntry(PinKind::UserPin, 0x01, 2)}, nullptr)) << "a card that already lost a try";
    EXPECT_FALSE(deposits({pinEntry(PinKind::UserPin, 0x01, 0)}, nullptr)) << "a blocked PIN";
}

TEST_F(PinGuard, TheOperatorsCountStandsInForACounterThePluginDoesNotReport)
{
    const std::vector<PinStatusEntry> pins{pinEntry(PinKind::UserPin, 0x80, std::nullopt)};
    EXPECT_TRUE(deposits(pins, "3"));
    EXPECT_TRUE(deposits({}, "3")) << "the operator read a counter the plugin does not list";
    EXPECT_FALSE(deposits(pins, "2"));
    for (const char* notACount : {"x", "3x", " 3", "-1", "3.0", "0x3"}) {
        SCOPED_TRACE(notACount);
        EXPECT_FALSE(deposits(pins, notACount));
        EXPECT_FALSE(deposits({pinEntry(PinKind::UserPin, 0x01, 3)}, notACount))
            << "a count the operator gave and nobody can read is not ignored";
    }
}

// The plugin does not say which PIN the key asks for, so a counter it reports
// for one PIN says nothing about another.
TEST_F(PinGuard, AnotherPinsCounterDoesNotCoverAPinWithoutOne)
{
    const std::vector<PinStatusEntry> pins{pinEntry(PinKind::UserPin, 0x01, 3),
                                           pinEntry(PinKind::SignPin, 0x02, std::nullopt)};
    EXPECT_FALSE(deposits(pins, nullptr));
    EXPECT_TRUE(deposits(pins, "3")) << "the operator read the one the plugin does not report";
    EXPECT_EQ(knownPinTriesLeft(pins, "4"), std::optional<int>{3});
    EXPECT_EQ(knownPinTriesLeft(pins, "3"), std::optional<int>{3});
    EXPECT_FALSE(knownPinTriesLeft(pins, nullptr).has_value());
}

TEST_F(PinGuard, TheLowestKnownCountDecides)
{
    EXPECT_FALSE(deposits({pinEntry(PinKind::UserPin, 0x01, 3), pinEntry(PinKind::SignPin, 0x02, 2)}, nullptr));
    EXPECT_FALSE(deposits({pinEntry(PinKind::UserPin, 0x01, 3)}, "2")) << "the operator's count is part of the floor";
    EXPECT_EQ(knownPinTriesLeft({pinEntry(PinKind::UserPin, 0x01, 5), pinEntry(PinKind::Unknown, 0x00, 4)}, nullptr),
              std::optional<int>{4});
}

// A signature spends no try of a PUK or of a CAN.
TEST_F(PinGuard, APukAndACanDoNotCount)
{
    EXPECT_TRUE(deposits({pinEntry(PinKind::UserPin, 0x01, 3), pinEntry(PinKind::Puk, 0x02, std::nullopt),
                          pinEntry(PinKind::Can, 0x03, std::nullopt)},
                         nullptr));
    EXPECT_TRUE(deposits({pinEntry(PinKind::UserPin, 0x01, 3), pinEntry(PinKind::Puk, 0x02, 1)}, nullptr));
    EXPECT_FALSE(deposits({pinEntry(PinKind::Puk, 0x02, 10)}, nullptr)) << "a PUK's counter is not the PIN's";
}
