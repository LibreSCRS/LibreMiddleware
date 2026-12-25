// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pin_family_quirks.h"

#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <iterator>

using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::Plugin::Internal::FamilyId;
using LibreSCRS::Plugin::Internal::FamilyQuirks;
using LibreSCRS::Plugin::Internal::findFamilyQuirks;

TEST(PinFamilyQuirks, CurrentLkBlockedIsIssuerProcess)
{
    const auto* q = findFamilyQuirks(FamilyId::CurrentLkCardEdge);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->blockedRecovery(PinKind::UserPin), PinRecovery::IssuerProcess);
    EXPECT_TRUE(q->blockedGuidance(PinKind::UserPin).has_value());
}

TEST(PinFamilyQuirks, PivPukExhaustionIsTerminal)
{
    const auto* q = findFamilyQuirks(FamilyId::Piv);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->blockedRecovery(PinKind::Puk), PinRecovery::None);
    EXPECT_EQ(q->unblockStyle(PinKind::UserPin), UnblockStyle::SetsNewPin);
}

TEST(PinFamilyQuirks, UnknownFamilyHasNoRow)
{
    EXPECT_EQ(findFamilyQuirks(FamilyId::Unknown), nullptr);
}

TEST(PinFamilyQuirks, NoFamilyAdvertisesUnverifiedRrc)
{
    for (auto id :
         {FamilyId::CurrentLkCardEdge, FamilyId::AppletSuiteGen1, FamilyId::AppletSuiteGen2, FamilyId::AetPosta}) {
        const auto* q = findFamilyQuirks(id);
        ASSERT_NE(q, nullptr);
        EXPECT_FALSE(q->rrcVariantKnown(PinKind::UserPin));
        EXPECT_FALSE(q->rrcVariantKnown(PinKind::SignPin));
    }
}

TEST(PinFamilyQuirks, SecondSuiteStaysProbeUnsafeUntilVerified)
{
    // The state query sent through the generic command path is not measured
    // for the second applet-suite generation. An unmeasured probe could
    // consume retry or usage budget, so the gate stays shut. Where the card's
    // own counters are read instead, no probe is sent at all.
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen2);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->probeSafe);
}

TEST(PinFamilyQuirks, ProbeSafetyOfEveryRowIsUnchanged)
{
    // The counter probe gate of every family row. A row changes here only together with a measurement of its probe.
    struct Row
    {
        FamilyId id;
        bool probeSafe;
        const char* name;
    };
    const Row rows[] = {
        {FamilyId::CurrentLkCardEdge, true, "CurrentLkCardEdge"},
        {FamilyId::AppletSuiteGen1, true, "AppletSuiteGen1"},
        {FamilyId::AppletSuiteGen2, false, "AppletSuiteGen2"},
        {FamilyId::Piv, true, "Piv"},
        {FamilyId::AetPosta, false, "AetPosta"},
    };
    for (const Row& row : rows) {
        const auto* q = findFamilyQuirks(row.id);
        ASSERT_NE(q, nullptr) << row.name;
        EXPECT_EQ(q->probeSafe, row.probeSafe) << row.name;
    }
    EXPECT_EQ(findFamilyQuirks(FamilyId::Unknown), nullptr);

    // Every row the table holds is listed above: a row added later fails here until it is.
    std::size_t rowsInTheTable = 0;
    for (int id = 0; id <= 0xFF; ++id) {
        if (findFamilyQuirks(static_cast<FamilyId>(id)) != nullptr)
            ++rowsInTheTable;
    }
    EXPECT_EQ(rowsInTheTable, std::size(rows));
}

TEST(PinFamilyQuirks, IssuerToolFamilyCarriesKeyActivationGuidance)
{
    // The issuer-tool-only family row carries the display-only guidance
    // the derivation forwards; counter safety stays unverified.
    const auto* q = findFamilyQuirks(FamilyId::AetPosta);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->keyActivationGuidance.has_value());
    EXPECT_FALSE(q->probeSafe);
}

TEST(PinFamilyQuirks, PaceFamiliesFlagUsesPace)
{
    // The CAN classifier needs an interface-independent "this card uses PACE"
    // signal so a CAN is recognised on the contact interface too. It is set
    // only for the PACE-capable applet suites; every other family (and the
    // no-row Unknown) must leave it false so a fixed service PIN on a
    // non-PACE card is never promoted to a CAN.
    const auto* s1 = findFamilyQuirks(FamilyId::AppletSuiteGen1);
    const auto* s2 = findFamilyQuirks(FamilyId::AppletSuiteGen2);
    ASSERT_NE(s1, nullptr);
    ASSERT_NE(s2, nullptr);
    EXPECT_TRUE(s1->usesPace);
    EXPECT_TRUE(s2->usesPace);

    for (auto id : {FamilyId::CurrentLkCardEdge, FamilyId::Piv, FamilyId::AetPosta}) {
        const auto* q = findFamilyQuirks(id);
        ASSERT_NE(q, nullptr);
        EXPECT_FALSE(q->usesPace) << "non-PACE family must not set usesPace";
    }
}

// What the card's own objects and its directory say about an unblock is asked
// of one family alone: every other card keeps its row's answer.
TEST(PinFamilyQuirks, OnlyTheSecondAppletSuiteReadsItsStateFromTheCard)
{
    for (auto id : {FamilyId::CurrentLkCardEdge, FamilyId::AppletSuiteGen1, FamilyId::Piv, FamilyId::AetPosta}) {
        const auto* q = findFamilyQuirks(id);
        ASSERT_NE(q, nullptr);
        EXPECT_FALSE(q->stateFromCard) << static_cast<int>(id);
    }
    EXPECT_TRUE(findFamilyQuirks(FamilyId::AppletSuiteGen2)->stateFromCard);
}

TEST(PinFamilyQuirks, AppletSuiteGenerationsCarryIsoExecutionDefaults)
{
    // Row-level command forms. Transport change and key activation keep the
    // shared ISO defaults on both generations: [HW-VERIFY] placeholders, not
    // confirmed per-family behaviour. The unblock form differs: the second
    // generation resets after a separate PUK verification, with the P1
    // values of its command set; the first generation advertises none.
    for (auto id : {FamilyId::AppletSuiteGen1, FamilyId::AppletSuiteGen2}) {
        const auto* q = findFamilyQuirks(id);
        ASSERT_NE(q, nullptr);

        if (id == FamilyId::AppletSuiteGen2) {
            EXPECT_TRUE(q->rrcAfterVerify);
            EXPECT_EQ(q->rrcP1WithNewValue, 0x02);
            EXPECT_EQ(q->rrcP1WithoutNewValue, 0x03);
        } else {
            EXPECT_FALSE(q->rrcAfterVerify);
            EXPECT_EQ(q->rrcP1WithNewValue, 0x00);
            EXPECT_EQ(q->rrcP1WithoutNewValue, 0x00);
        }

        EXPECT_EQ(q->transportChangeP1, 0x00);

        EXPECT_EQ(q->keyActivate.ins, 0x44);
        EXPECT_EQ(q->keyActivate.p1, 0x00);
        EXPECT_EQ(q->keyActivate.p2, 0x00);

        EXPECT_EQ(q->secStateClear, FamilyQuirks::SecStateClear::ReselectApplet);
    }
}
