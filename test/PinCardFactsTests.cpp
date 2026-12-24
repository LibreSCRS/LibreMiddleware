// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "pin_card_facts.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

using LibreSCRS::pkcs15::ConditionKind;
using LibreSCRS::pkcs15::pinCardFacts;
using LibreSCRS::pkcs15::ResolvedCondition;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::Plugin::Internal::PinCardFacts;
using ::pkcs15::SdoObject;

namespace {

// Positions in Card::pins and Card::ids; a grant names a PIN by them.
constexpr std::size_t kTarget = 0;
constexpr std::size_t kUnblockingCode = 1;
constexpr std::size_t kThirdPin = 2;

/// A PIN read whole, in normal mode, with tries left and no optional counter.
SdoObject pin(std::uint8_t authId)
{
    SdoObject o;
    o.type = 0x1041;
    o.authId = authId;
    o.lifeCycle = 0x05;
    o.counters.retriesMax = 3;
    o.counters.retriesLeft = 3;
    o.usage = SdoObject::PinUsage{.transportAuthId = {}, .minLength = {}, .maxLength = {}};
    return o;
}

struct Card
{
    std::vector<SdoObject> pins{pin(0x06), pin(0x03), pin(0x12)};
    std::vector<PinId> ids{PinId{.reference = 0x86, .scope = PinScope::Global, .dfPath = {}},
                           PinId{.reference = 0x93, .scope = PinScope::Global, .dfPath = {}},
                           PinId{.reference = 0x92, .scope = PinScope::Df, .dfPath = {0x0D, 0xF5}}};

    [[nodiscard]] PinCardFacts facts(const ResolvedCondition& change, const ResolvedCondition& unblock) const
    {
        return pinCardFacts(kTarget, pins, ids, change, unblock);
    }
};

ResolvedCondition condition(ConditionKind kind)
{
    ResolvedCondition c;
    c.kind = kind;
    return c;
}
const ResolvedCondition kAlways = condition(ConditionKind::Always);
const ResolvedCondition kNever = condition(ConditionKind::Never);
const ResolvedCondition kUnresolved = condition(ConditionKind::Unresolved);

ResolvedCondition::Grant normal(std::size_t pin)
{
    return {.pin = pin, .transportMode = false};
}
ResolvedCondition::Grant transport(std::size_t pin)
{
    return {.pin = pin, .transportMode = true};
}
ResolvedCondition resolved(std::vector<ResolvedCondition::Grant> pins)
{
    ResolvedCondition c;
    c.kind = ConditionKind::Resolved;
    c.pins = std::move(pins);
    return c;
}
ResolvedCondition withOtherAuthentication(ResolvedCondition c)
{
    c.otherAuthentication = true;
    return c;
}
ResolvedCondition withUnreadReference(ResolvedCondition c)
{
    c.unreadReference = true;
    return c;
}

void expectNoUnblockOffer(const PinCardFacts& f, PinRecovery recovery)
{
    EXPECT_FALSE(f.unblockedBy.has_value());
    EXPECT_EQ(f.unblockStyle, UnblockStyle::Unknown);
    EXPECT_EQ(f.recovery, recovery);
}

} // namespace

// ---- counters, lengths, mode ----

TEST(PinCardFacts, CountersAndLengthsAreCopiedFromTheObject)
{
    Card card;
    auto& target = card.pins[kTarget];
    target.counters = {.retriesLeft = 2, .retriesMax = 3, .usesLeft = 7, .usesMax = 9, .unblocksLeft = 4};
    target.usage->minLength = 6;
    target.usage->maxLength = 12;

    const PinCardFacts f = card.facts(kUnresolved, kUnresolved);
    EXPECT_EQ(f.retriesLeft, 2);
    EXPECT_EQ(f.retriesMax, 3);
    EXPECT_EQ(f.usesLeft, 7);
    EXPECT_EQ(f.usesMax, 9);
    EXPECT_EQ(f.unblocksLeft, 4);
    EXPECT_EQ(f.minLength, 6);
    EXPECT_EQ(f.maxLength, 12);
    EXPECT_FALSE(f.blocked);
    EXPECT_FALSE(f.transport);
    EXPECT_FALSE(f.strandsAKey) << "decided where the keys are read, never here";
}

TEST(PinCardFacts, FieldsTheObjectDoesNotCarryStayEmpty)
{
    Card card;
    card.pins[kTarget].counters = {};
    const PinCardFacts f = card.facts(kUnresolved, kUnresolved);
    EXPECT_FALSE(f.retriesLeft.has_value());
    EXPECT_FALSE(f.retriesMax.has_value());
    EXPECT_FALSE(f.usesLeft.has_value());
    EXPECT_FALSE(f.usesMax.has_value());
    EXPECT_FALSE(f.unblocksLeft.has_value());
    EXPECT_FALSE(f.minLength.has_value());
    EXPECT_FALSE(f.maxLength.has_value());
    EXPECT_FALSE(f.blocked) << "an absent counter is not a counter at zero";
}

TEST(PinCardFacts, CountersOfTheTargetAreTakenNotThoseOfAnotherPin)
{
    Card card;
    card.pins[kUnblockingCode].counters.retriesLeft = 0;
    card.pins[kThirdPin].counters.usesLeft = 0;
    const PinCardFacts f = pinCardFacts(kThirdPin, card.pins, card.ids, kUnresolved, kUnresolved);
    EXPECT_EQ(f.retriesLeft, 3);
    EXPECT_EQ(f.usesLeft, 0);
    EXPECT_TRUE(f.blocked);
}

TEST(PinCardFacts, TransportIdentifierInTheUsagePartMeansTransportMode)
{
    Card card;
    card.pins[kTarget].usage->transportAuthId = 0x2C;
    EXPECT_TRUE(card.facts(kUnresolved, kUnresolved).transport);
}

TEST(PinCardFacts, ZeroTransportIdentifierIsNormalMode)
{
    Card card;
    card.pins[kTarget].usage->transportAuthId = 0x00;
    EXPECT_FALSE(card.facts(kUnresolved, kUnresolved).transport);
}

// ---- blocked ----

TEST(PinCardFacts, NoTriesLeftIsBlocked)
{
    Card card;
    card.pins[kTarget].counters.retriesLeft = 0;
    EXPECT_TRUE(card.facts(kUnresolved, kUnresolved).blocked);
}

TEST(PinCardFacts, NoUsesLeftIsBlocked)
{
    Card card;
    card.pins[kTarget].counters.usesMax = 5;
    card.pins[kTarget].counters.usesLeft = 0;
    EXPECT_TRUE(card.facts(kUnresolved, kUnresolved).blocked);
}

TEST(PinCardFacts, TriesAndUsesAboveZeroAreNotBlocked)
{
    Card card;
    card.pins[kTarget].counters.retriesLeft = 1;
    card.pins[kTarget].counters.usesLeft = 1;
    EXPECT_FALSE(card.facts(kUnresolved, kUnresolved).blocked);
}

TEST(PinCardFacts, NoUnblocksLeftDoesNotBlockThePin)
{
    Card card;
    card.pins[kTarget].counters.unblocksLeft = 0;
    EXPECT_FALSE(card.facts(kUnresolved, kUnresolved).blocked);
}

// ---- change ----

TEST(PinCardFacts, ChangeNobodyMayDoIsProvenImpossible)
{
    EXPECT_EQ(Card{}.facts(kNever, kUnresolved).changeProven, false);
}

TEST(PinCardFacts, ChangeAnybodyMayDoIsProven)
{
    EXPECT_EQ(Card{}.facts(kAlways, kUnresolved).changeProven, true);
}

TEST(PinCardFacts, ChangeGrantedToTheTargetIsProven)
{
    EXPECT_EQ(Card{}.facts(resolved({normal(kUnblockingCode), normal(kTarget)}), kUnresolved).changeProven, true);
}

TEST(PinCardFacts, ChangeGrantedOnlyToOthersIsProvenImpossible)
{
    EXPECT_EQ(Card{}.facts(resolved({normal(kUnblockingCode)}), kUnresolved).changeProven, false);
    EXPECT_EQ(Card{}.facts(withOtherAuthentication(resolved({})), kUnresolved).changeProven, false);
}

TEST(PinCardFacts, ChangeThatDidNotResolveProvesNothing)
{
    EXPECT_FALSE(Card{}.facts(kUnresolved, kUnresolved).changeProven.has_value());
}

TEST(PinCardFacts, ChangeIsJudgedInTheModeTheTargetIsIn)
{
    Card inTransport;
    inTransport.pins[kTarget].usage->transportAuthId = 0x2C;
    EXPECT_EQ(inTransport.facts(resolved({transport(kTarget)}), kUnresolved).changeProven, true);
    EXPECT_EQ(inTransport.facts(resolved({normal(kTarget)}), kUnresolved).changeProven, false)
        << "what the PIN would grant in normal mode it does not grant now";

    EXPECT_EQ(Card{}.facts(resolved({transport(kTarget)}), kUnresolved).changeProven, false)
        << "what the PIN granted in transport mode it no longer grants";
}

TEST(PinCardFacts, ChangeWithAReferenceNobodyReadIsNotProvenImpossible)
{
    // Some user authentication that was not read satisfies the condition too: that the PINs read do not
    // is then no proof.
    const auto change = withUnreadReference(resolved({normal(kUnblockingCode)}));
    EXPECT_FALSE(Card{}.facts(change, kUnresolved).changeProven.has_value());
    EXPECT_FALSE(Card{}.facts(withUnreadReference(resolved({})), kUnresolved).changeProven.has_value());

    const auto granted = withUnreadReference(resolved({normal(kTarget)}));
    EXPECT_EQ(Card{}.facts(granted, kUnresolved).changeProven, true) << "a grant that was read stays a grant";
}

// ---- unblock: who ----

TEST(PinCardFacts, UnblockNobodyMayDoIsTheIssuers)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, kNever), PinRecovery::IssuerProcess);
}

TEST(PinCardFacts, UnblockByOneOtherPinThatMayAlsoChangeIsUnblockAndChange)
{
    const Card card;
    const auto change = resolved({normal(kTarget), normal(kUnblockingCode)});
    const PinCardFacts f = card.facts(change, resolved({normal(kUnblockingCode)}));
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
    EXPECT_EQ(f.recovery, PinRecovery::HolderViaPuk);
    EXPECT_EQ(f.unblockStyle, UnblockStyle::UnblockAndChange);
}

TEST(PinCardFacts, UnblockByOneOtherPinThatMayNotChangeIsResetOnly)
{
    const Card card;
    for (const ResolvedCondition& change :
         {resolved({normal(kTarget)}), kNever, kUnresolved, resolved({transport(kUnblockingCode)}),
          withUnreadReference(resolved({normal(kTarget)}))}) {
        const PinCardFacts f = card.facts(change, resolved({normal(kUnblockingCode)}));
        ASSERT_TRUE(f.unblockedBy.has_value());
        EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
        EXPECT_EQ(f.recovery, PinRecovery::HolderViaPuk);
        EXPECT_EQ(f.unblockStyle, UnblockStyle::ResetOnly);
    }
}

TEST(PinCardFacts, UnblockingPinMayChangeWhenAnybodyMay)
{
    const PinCardFacts f = Card{}.facts(kAlways, resolved({normal(kUnblockingCode)}));
    EXPECT_EQ(f.unblockStyle, UnblockStyle::UnblockAndChange);
}

TEST(PinCardFacts, UnblockingPinIsNamedByItsOwnId)
{
    const Card card;
    const PinCardFacts f = card.facts(kUnresolved, resolved({normal(kThirdPin)}));
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(*f.unblockedBy, card.ids[kThirdPin]);
}

TEST(PinCardFacts, TargetItselfIsNotAnotherPin)
{
    const Card card;
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kTarget)})), PinRecovery::Unknown);

    const PinCardFacts f = card.facts(kUnresolved, resolved({normal(kTarget), normal(kUnblockingCode)}));
    ASSERT_TRUE(f.unblockedBy.has_value()) << "beside the target there is exactly one other PIN";
    EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
}

TEST(PinCardFacts, TargetItselfBesideAnotherAuthenticationIsTheIssuers)
{
    const auto unblock = withOtherAuthentication(resolved({normal(kTarget)}));
    expectNoUnblockOffer(Card{}.facts(kUnresolved, unblock), PinRecovery::IssuerProcess);
}

TEST(PinCardFacts, UnblockOnlyByAnotherAuthenticationIsTheIssuers)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, withOtherAuthentication(resolved({}))), PinRecovery::IssuerProcess);
}

TEST(PinCardFacts, UnblockByOneOtherPinBesideAnotherAuthenticationIsStillTheHolders)
{
    const Card card;
    const PinCardFacts f = card.facts(kUnresolved, withOtherAuthentication(resolved({normal(kUnblockingCode)})));
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
    EXPECT_EQ(f.recovery, PinRecovery::HolderViaPuk);
}

TEST(PinCardFacts, UnblockByTwoOtherPinsIsUnknown)
{
    const auto unblock = resolved({normal(kUnblockingCode), normal(kThirdPin)});
    expectNoUnblockOffer(Card{}.facts(kUnresolved, unblock), PinRecovery::Unknown);
    expectNoUnblockOffer(Card{}.facts(kUnresolved, withUnreadReference(unblock)), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockThatDidNotResolveIsUnknown)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, kUnresolved), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockAnybodyMayDoNamesNoPin)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, kAlways), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockWithNoPinAndNoOtherAuthenticationIsUnknown)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, resolved({})), PinRecovery::Unknown);
}

// Any one alternative is enough: what else would do as well takes nothing from the PIN that was read.
TEST(PinCardFacts, UnblockByOneOtherPinBesideAReferenceNobodyReadIsStillTheHolders)
{
    const Card card;
    const PinCardFacts f = card.facts(kUnresolved, withUnreadReference(resolved({normal(kUnblockingCode)})));
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
    EXPECT_EQ(f.unblockStyle, UnblockStyle::ResetOnly);
    EXPECT_EQ(f.recovery, PinRecovery::HolderViaPuk);
}

TEST(PinCardFacts, UnblockByNobodyReadIsUnknown)
{
    const Card card;
    const auto noPin = withOtherAuthentication(withUnreadReference(resolved({})));
    expectNoUnblockOffer(card.facts(kUnresolved, noPin), PinRecovery::Unknown);
    expectNoUnblockOffer(card.facts(kUnresolved, withUnreadReference(resolved({}))), PinRecovery::Unknown);
}

// ---- unblock: the other PIN counts in normal mode only ----

TEST(PinCardFacts, GrantOfTheOtherPinsTransportModeIsNoOffer)
{
    expectNoUnblockOffer(Card{}.facts(kUnresolved, resolved({transport(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, TransportModeGrantOfAThirdPinDoesNotMakeTwo)
{
    const Card card;
    const PinCardFacts f = card.facts(kUnresolved, resolved({normal(kUnblockingCode), transport(kThirdPin)}));
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(*f.unblockedBy, card.ids[kUnblockingCode]);
}

TEST(PinCardFacts, UnblockingPinThatIsInTransportModeIsNoOffer)
{
    Card card;
    card.pins[kUnblockingCode].usage->transportAuthId = 0x2D;
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockingPinWhoseUsagePartWasNotReadIsNoOffer)
{
    Card card;
    card.pins[kUnblockingCode].usage.reset();
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

// ---- unblock: presentable right now ----

TEST(PinCardFacts, UnblockingPinWithNoTriesLeftIsNoOffer)
{
    Card card;
    card.pins[kUnblockingCode].counters.retriesLeft = 0;
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockingPinWhoseTriesWereNotReadIsNoOffer)
{
    Card card;
    card.pins[kUnblockingCode].counters.retriesLeft.reset();
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockingPinWithNoUsesLeftIsNoOffer)
{
    Card card;
    card.pins[kUnblockingCode].counters.usesLeft = 0;
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, TargetWithNoUnblocksLeftIsNoOffer)
{
    Card card;
    card.pins[kTarget].counters.unblocksLeft = 0;
    expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
}

TEST(PinCardFacts, UnblockCounterOfTheUnblockingPinIsNotTheTargets)
{
    Card card;
    card.pins[kUnblockingCode].counters.unblocksLeft = 0;
    card.pins[kTarget].counters.unblocksLeft = 2;
    EXPECT_TRUE(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})).unblockedBy.has_value());
}

TEST(PinCardFacts, TargetWithoutAnUnblockCounterIsNotLimited)
{
    Card card;
    ASSERT_FALSE(card.pins[kTarget].counters.unblocksLeft.has_value());
    EXPECT_TRUE(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})).unblockedBy.has_value());
}

TEST(PinCardFacts, UnblockingPinWithoutAUseCounterIsNotLimited)
{
    Card card;
    ASSERT_FALSE(card.pins[kUnblockingCode].counters.usesLeft.has_value());
    EXPECT_TRUE(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})).unblockedBy.has_value());

    card.pins[kUnblockingCode].counters.usesLeft = 1;
    EXPECT_TRUE(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})).unblockedBy.has_value());
}

TEST(PinCardFacts, UnblockingPinThatIsNotActiveIsNoOffer)
{
    for (const std::uint8_t lifeCycle : {0x03, 0x04, 0x0F}) {
        Card card;
        card.pins[kUnblockingCode].lifeCycle = lifeCycle;
        expectNoUnblockOffer(card.facts(kUnresolved, resolved({normal(kUnblockingCode)})), PinRecovery::Unknown);
    }
    Card unread;
    unread.pins[kUnblockingCode].lifeCycle.reset();
    EXPECT_TRUE(unread.facts(kUnresolved, resolved({normal(kUnblockingCode)})).unblockedBy.has_value())
        << "a life cycle that was not read withholds nothing";
}

TEST(PinCardFacts, BlockedTargetKeepsItsUnblockOffer)
{
    Card card;
    card.pins[kTarget].counters.retriesLeft = 0;
    const PinCardFacts f = card.facts(kUnresolved, resolved({normal(kUnblockingCode)}));
    EXPECT_TRUE(f.blocked);
    ASSERT_TRUE(f.unblockedBy.has_value());
    EXPECT_EQ(f.recovery, PinRecovery::HolderViaPuk);
}
