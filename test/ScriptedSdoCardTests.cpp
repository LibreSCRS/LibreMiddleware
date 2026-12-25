// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The scripted card that models data-object access rules, tested on its own.
// Every test that drives the plugin or the card layer over it leans on these
// rules; a card that granted too much would turn those tests green for
// nothing. The card is driven by raw commands: nothing of the code under
// test stands between a test and the answer it asserts.

#include "Pkcs15PluginRig.h"
#include "ScriptedSdoCard.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest-spi.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::kPuk;
using LibreSCRS::TestSupport::kTransportValue;
using LibreSCRS::TestSupport::kUserPin;
using LibreSCRS::TestSupport::measuredShapeBCard;
using LibreSCRS::TestSupport::ScriptedSdoCard;

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint16_t kMf = 0x3F00;
constexpr std::uint16_t kApplicationDf = 0x5015;
constexpr std::uint16_t kSignatureDf = 0x0DF5;

// References as the authentication object directory names them.
constexpr std::uint8_t kUserPinRef = 0x86;
constexpr std::uint8_t kSignaturePinRef = 0x92;
constexpr std::uint8_t kPukRef = 0x93;
// The unblocking code lives in the root: from a DF below it the card reaches it only under its global
// reference, bit 8 clear (as measured).
constexpr std::uint8_t kPukFromBelowTheRoot = 0x13;

// A value no PIN of the card holds, of a length every PIN accepts.
constexpr std::string_view kWrongValue = "999999";
constexpr std::string_view kNewValue = "135790";

Bytes bytes(std::string_view text)
{
    return {text.begin(), text.end()};
}

Bytes operator+(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

APDUCommand apdu(std::uint8_t cla, std::uint8_t ins, std::uint8_t p1, std::uint8_t p2, Bytes data = {},
                 bool hasLe = false)
{
    return APDUCommand{.cla = cla, .ins = ins, .p1 = p1, .p2 = p2, .data = std::move(data), .le = 0, .hasLe = hasLe};
}

APDUCommand select(std::uint16_t fid)
{
    return apdu(0x00, 0xA4, 0x00, 0x0C, {static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid & 0xFF)});
}

APDUCommand selectApplication()
{
    return apdu(0x00, 0xA4, 0x04, 0x0C, {0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35});
}

// The two queries as they were measured on the wire: control parameters, and
// a PIN's usage parameters.
APDUCommand controlQuery(std::uint8_t orf)
{
    return apdu(0x00, 0xCB, 0x3F, 0xFF, {0x4D, 0x08, 0x70, 0x06, 0xBF, 0x80, orf, 0x02, 0x62, 0x80}, true);
}

APDUCommand usageQuery(std::uint8_t orf)
{
    return apdu(0x00, 0xCB, 0x3F, 0xFF, {0x4D, 0x09, 0x70, 0x07, 0xBF, 0x80, orf, 0x03, 0x7F, 0x41, 0x80}, true);
}

APDUCommand verify(std::uint8_t reference, std::string_view value)
{
    return apdu(0x00, 0x20, 0x00, reference, bytes(value));
}

APDUCommand verifyStatus(std::uint8_t reference)
{
    return apdu(0x00, 0x20, 0x00, reference, {}, true);
}

APDUCommand change(std::uint8_t p1, std::uint8_t reference, Bytes data)
{
    return apdu(0x00, 0x24, p1, reference, std::move(data));
}

APDUCommand reset(std::uint8_t p1, std::uint8_t reference, Bytes data = {})
{
    return apdu(0x00, 0x2C, p1, reference, std::move(data));
}

APDUCommand activateObject(std::uint8_t orf)
{
    return apdu(0x80, 0x44, 0x00, 0x07, {0x00, orf});
}

std::uint16_t send(ScriptedSdoCard& card, const APDUCommand& cmd)
{
    return card(cmd).statusWord();
}

// Makes @p df the current DF the way a path from the root does.
void enter(ScriptedSdoCard& card, std::uint16_t df)
{
    ASSERT_EQ(send(card, select(kMf)), 0x9000);
    if (df != kMf) {
        ASSERT_EQ(send(card, select(df)), 0x9000);
    }
}

bool holds(const ScriptedSdoCard& card, std::uint16_t df, std::uint8_t authId)
{
    return card.acquired.contains({df, authId});
}

} // namespace

// ---------------------------------------------------------------------------
// Reading an object.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, ObjectIsReadOnlyFromItsOwnDf)
{
    auto card = measuredShapeBCard();

    enter(card, kSignatureDf);
    const APDUResponse own = card(controlQuery(0x12));
    EXPECT_EQ(own.statusWord(), 0x9000);
    EXPECT_EQ(own.data, (Bytes{0x70, 0x37, 0xBF, 0x80, 0x12, 0x33, 0x62, 0x31,                                     //
                               0x82, 0x03, 0x10, 0x41, 0x22,                                                       //
                               0x83, 0x02, 0x00, 0x12,                                                             //
                               0x86, 0x0C, 0x00, 0x2C, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05, //
                               0x87, 0x0C, 0x10, 0x2C, 0x29, 0x10, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05, //
                               0x8A, 0x01, 0x05, 0x99, 0x01, 0x14, 0x9A, 0x01, 0x03, 0x9B, 0x01, 0x03}));

    // The same query from the DF above and from the one beside it.
    enter(card, kMf);
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x6A88);
    enter(card, kApplicationDf);
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x6A88);

    // And an object of the root is not there from below.
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, controlQuery(0x06)), 0x6A88);
    enter(card, kMf);
    EXPECT_EQ(send(card, controlQuery(0x06)), 0x9000);
}

TEST(ScriptedSdoCard, MeasuredObjectsAnswerInTheirMeasuredShape)
{
    auto card = measuredShapeBCard();

    enter(card, kMf);
    // The user PIN: no life-cycle field, no unblock count.
    EXPECT_EQ(card(controlQuery(0x06)).data,
              (Bytes{0x70, 0x23, 0xBF, 0x80, 0x06, 0x1F, 0x62, 0x1D, 0x82, 0x03, 0x10, 0x41, 0x06,
                     0x83, 0x02, 0x00, 0x06, 0x86, 0x05, 0x00, 0x13, 0x13, 0x00, 0x0C, 0x87, 0x05,
                     0x10, 0x13, 0x13, 0x10, 0x0C, 0x9A, 0x01, 0x03, 0x9B, 0x01, 0x03}));
    // The unblocking code: thirty uses, no life-cycle field.
    EXPECT_EQ(card(controlQuery(0x13)).data,
              (Bytes{0x70, 0x3C, 0xBF, 0x80, 0x13, 0x38, 0x62, 0x36, 0x82, 0x03, 0x10, 0x41, 0x03, 0x83, 0x02, 0x00,
                     0x13, 0x86, 0x0C, 0x00, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x05, 0x87,
                     0x0C, 0x10, 0xFF, 0xFF, 0x10, 0x0C, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x05, 0x99, 0x01, 0x05,
                     0x9A, 0x01, 0x05, 0x9B, 0x01, 0x05, 0x9C, 0x02, 0x00, 0x1E, 0x9D, 0x02, 0x00, 0x1E}));

    enter(card, kSignatureDf);
    // The deactivated signature key: a reference above 31 carried whole.
    EXPECT_EQ(card(controlQuery(0x46)).data,
              (Bytes{0x70, 0x22, 0xBF, 0x80, 0x46, 0x1E, 0x62, 0x1C, 0x82, 0x02, 0x10, 0x5B,
                     0x83, 0x02, 0x00, 0x46, 0x86, 0x0C, 0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05,
                     0x0C, 0x05, 0x22, 0xFF, 0xFF, 0x22, 0x8A, 0x01, 0x04, 0x9E, 0x01, 0x01}));
    // The authentication state behind the signature PIN's unblock condition.
    EXPECT_EQ(card(controlQuery(0x29)).data,
              (Bytes{0x70, 0x23, 0xBF, 0x80, 0x29, 0x1F, 0x62, 0x1D, 0x82, 0x10, 0x10, 0x43, 0x29,
                     0x0C, 0xA4, 0x08, 0x00, 0x22, 0xA4, 0x08, 0x00, 0x03, 0xA4, 0x08, 0x00, 0x2C,
                     0x83, 0x02, 0x00, 0x29, 0x86, 0x05, 0xFF, 0x00, 0xFF, 0x00, 0xFF}));
}

TEST(ScriptedSdoCard, MeasuredCardHoldsWhatWasMeasured)
{
    auto card = measuredShapeBCard();

    // Three PINs, two of them in the root.
    EXPECT_EQ(card.pin(kUserPinRef).authId, 0x06);
    EXPECT_EQ(card.pin(kPukRef).authId, 0x03);
    EXPECT_EQ(card.pin(kSignaturePinRef).authId, 0x22);
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x2C);
    EXPECT_EQ(card.pin(kUserPinRef).transportAuthId, 0x00);
    EXPECT_EQ(card.pin(kPukRef).transportAuthId, 0x00);

    // Two keys the private key directory names, each in its own DF.
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x04);
    EXPECT_FALSE(card.object(kApplicationDf, 0x47).lifeCycle.has_value());

    // Spare objects still being initialised: a PIN, an unblocking code, a key.
    EXPECT_EQ(card.object(kSignatureDf, 0x19).lifeCycle, 0x03);
    EXPECT_EQ(card.object(kMf, 0x14).lifeCycle, 0x03);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x03);

    // Four authentication states in the signature DF, two in the root.
    const auto states = [&card](std::uint16_t df) {
        return std::ranges::count_if(card.objects.at(df), [](const auto& entry) {
            return entry.second.kind == ScriptedSdoCard::Kind::AuthState;
        });
    };
    EXPECT_EQ(states(kSignatureDf), 4);
    EXPECT_EQ(states(kMf), 2);
    EXPECT_EQ(states(kApplicationDf), 0);
}

TEST(ScriptedSdoCard, ClosedObjectRefusesBothQueries)
{
    auto card = measuredShapeBCard();

    // The card access number is closed as measured.
    enter(card, kMf);
    EXPECT_EQ(send(card, controlQuery(0x02)), 0x6982);
    EXPECT_EQ(send(card, usageQuery(0x02)), 0x6982);

    // Any object can be closed by a test.
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x9000);
    card.closeObject(kSignatureDf, 0x12);
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x6982);
    EXPECT_EQ(send(card, usageQuery(0x12)), 0x6982);
}

TEST(ScriptedSdoCard, UsageQueryOfAPinCarriesTransportIdentifierAndLengths)
{
    auto card = measuredShapeBCard();

    enter(card, kSignatureDf);
    const APDUResponse transport = card(usageQuery(0x12));
    EXPECT_EQ(transport.statusWord(), 0x9000);
    EXPECT_EQ(transport.data, (Bytes{0x70, 0x10, 0xBF, 0x80, 0x12, 0x0C, 0x7F, 0x41, 0x09, //
                                     0x40, 0x01, 0x2C, 0x80, 0x01, 0x06, 0x81, 0x01, 0x06}));

    // A PIN that is not in transport mode says so with 00; ten bytes long.
    enter(card, kMf);
    EXPECT_EQ(card(usageQuery(0x13)).data, (Bytes{0x70, 0x10, 0xBF, 0x80, 0x13, 0x0C, 0x7F, 0x41, 0x09, //
                                                  0x40, 0x01, 0x00, 0x80, 0x01, 0x0A, 0x81, 0x01, 0x0A}));
}

TEST(ScriptedSdoCard, QueriesTheCardDoesNotServeFindNothing)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    // A key has no usage part of this kind.
    EXPECT_EQ(send(card, usageQuery(0x46)), 0x6A88);
    // Another object class in the tag.
    EXPECT_EQ(
        send(card, apdu(0x00, 0xCB, 0x3F, 0xFF, {0x4D, 0x08, 0x70, 0x06, 0xBF, 0x81, 0x12, 0x02, 0x62, 0x80}, true)),
        0x6A88);
    // An object nobody put there.
    EXPECT_EQ(send(card, controlQuery(0x7A)), 0x6A88);
    // A query of another shape altogether.
    EXPECT_EQ(send(card, apdu(0x00, 0xCB, 0x3F, 0xFF, {0x4D, 0x02, 0x70, 0x00}, true)), 0x6A80);
}

// ---------------------------------------------------------------------------
// VERIFY and what it grants.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, VerifyInTransportModeGrantsTheTransportIdentifierOnly)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_TRUE(holds(card, kSignatureDf, 0x2C));
    EXPECT_FALSE(holds(card, kSignatureDf, 0x22));
    EXPECT_EQ(card.acquired.size(), 1u);
}

TEST(ScriptedSdoCard, VerifyInNormalModeGrantsThePinsOwnIdentifier)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    EXPECT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_TRUE(holds(card, kMf, 0x06));
    EXPECT_EQ(card.acquired.size(), 1u);

    // The signature PIN once it has left transport mode.
    card.pin(kSignaturePinRef).transportAuthId = 0x00;
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_TRUE(holds(card, kSignatureDf, 0x22));
    EXPECT_FALSE(holds(card, kSignatureDf, 0x2C));
}

TEST(ScriptedSdoCard, VerifyOfAReferenceTheCurrentDfDoesNotReachFindsNothing)
{
    auto card = measuredShapeBCard();

    // The signature PIN lives below the root: from the root it is not there.
    enter(card, kMf);
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x6A88);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    // The card access number is not a PIN to present.
    EXPECT_EQ(send(card, verifyStatus(0x02)), 0x6A88);
    EXPECT_TRUE(card.acquired.empty());
}

TEST(ScriptedSdoCard, SelectByAidForgetsEveryAuthentication)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);

    // Moving through the tree keeps what was acquired.
    EXPECT_EQ(send(card, select(kSignatureDf)), 0x9000);
    EXPECT_EQ(send(card, select(kMf)), 0x9000);
    EXPECT_TRUE(holds(card, kMf, 0x06));

    EXPECT_EQ(send(card, selectApplication()), 0x9000);
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(card.currentDf(), kApplicationDf);
}

TEST(ScriptedSdoCard, StrictSelectForgetsOnEverySelect)
{
    auto card = measuredShapeBCard();
    card.strictSelect = true;
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    ASSERT_TRUE(holds(card, kMf, 0x06));

    EXPECT_EQ(send(card, select(kMf)), 0x9000);
    EXPECT_TRUE(card.acquired.empty());

    // A SELECT that finds nothing forgets as well.
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_EQ(send(card, select(0x7777)), 0x6A82);
    EXPECT_TRUE(card.acquired.empty());
}

TEST(ScriptedSdoCard, VerifyWithoutDataReportsTheStateAndCostsNothing)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    EXPECT_EQ(send(card, verifyStatus(kUserPinRef)), 0x63C3);
    EXPECT_EQ(send(card, verifyStatus(kPukRef)), 0x63C5);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kPukRef).retriesLeft, 5);
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 30);
    EXPECT_TRUE(card.acquired.empty());

    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_EQ(send(card, verifyStatus(kUserPinRef)), 0x9000);

    card.blockPin(kUserPinRef);
    EXPECT_EQ(send(card, verifyStatus(kUserPinRef)), 0x6983);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 0);
}

// Inferred from a control on the card, not measured per ask: one VERIFY with
// the unblocking code and three asks without data, two of them answered
// 9000, cost three uses. The fake takes the conservative reading: an ask
// answered 9000 on an object that counts uses spends one. An ask answered
// 63Cx spends nothing, as measured.
TEST(ScriptedSdoCard, AStatusAskAnsweredAsGrantedSpendsAUseOfACountedPin)
{
    auto card = measuredShapeBCard();
    card.statusAsks.expected = true;
    enter(card, kMf);
    ASSERT_EQ(send(card, verifyStatus(kPukRef)), 0x63C5);
    ASSERT_EQ(card.pin(kPukRef).usesLeft, 30);

    ASSERT_EQ(send(card, verify(kPukRef, kPuk)), 0x9000);
    ASSERT_EQ(card.pin(kPukRef).usesLeft, 29);
    EXPECT_EQ(send(card, verifyStatus(kPukRef)), 0x9000);
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 28);
    EXPECT_EQ(card.statusAsks.spent, std::vector<std::uint8_t>{kPukRef});

    // A PIN that counts no uses spends nothing on the same ask.
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    ASSERT_FALSE(card.pin(kUserPinRef).usesLeft.has_value());
    EXPECT_EQ(send(card, verifyStatus(kUserPinRef)), 0x9000);
    EXPECT_EQ(card.statusAsks.spent, std::vector<std::uint8_t>{kPukRef});
}

// A card that spent a use on a status ask, in a test that did not say it
// would, fails that test when it goes: every test over this card checks
// that no path asks a counted PIN while it may be granted.
TEST(ScriptedSdoCard, AnUnannouncedSpendingStatusAskFailsTheTest)
{
    EXPECT_NONFATAL_FAILURE(
        {
            auto card = measuredShapeBCard();
            enter(card, kMf);
            (void)send(card, verify(kPukRef, kPuk));
            (void)send(card, verifyStatus(kPukRef));
        },
        "status ask");
}

TEST(ScriptedSdoCard, WrongVerifyCostsATryAndTheLastOneBlocks)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    EXPECT_EQ(send(card, verify(kUserPinRef, kWrongValue)), 0x63C2);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 2);
    EXPECT_EQ(send(card, verify(kUserPinRef, kWrongValue)), 0x63C1);
    EXPECT_EQ(send(card, verify(kUserPinRef, kWrongValue)), 0x6983);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 0);
    EXPECT_TRUE(card.acquired.empty());

    // Blocked: the right value is refused too, and the count stays at zero.
    EXPECT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x6983);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 0);
    EXPECT_TRUE(card.acquired.empty());
}

TEST(ScriptedSdoCard, RightVerifyRestoresTheTries)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    ASSERT_EQ(send(card, verify(kUserPinRef, kWrongValue)), 0x63C2);
    EXPECT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 3);
}

TEST(ScriptedSdoCard, VerifyOfAPinWithNoUsesLeftIsBlocked)
{
    auto card = measuredShapeBCard();
    card.exhaustPukUses();
    enter(card, kMf);

    EXPECT_EQ(card.pin(kPukRef).usesLeft, 0);
    EXPECT_EQ(send(card, verify(kPukRef, kPuk)), 0x6983);
    EXPECT_EQ(send(card, verifyStatus(kPukRef)), 0x6983);
    EXPECT_EQ(card.pin(kPukRef).retriesLeft, 5);
    EXPECT_TRUE(card.acquired.empty());

    // The control parameters say why.
    const APDUResponse control = card(controlQuery(0x13));
    const Bytes none = {0x9D, 0x02, 0x00, 0x00};
    EXPECT_NE(std::search(control.data.begin(), control.data.end(), none.begin(), none.end()), control.data.end());
}

TEST(ScriptedSdoCard, InactivePinIsNotVerified)
{
    auto card = measuredShapeBCard();
    card.setPinLcs(kSignaturePinRef, 0x03);
    enter(card, kSignatureDf);

    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), ScriptedSdoCard::kObjectNotActive);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_TRUE(card.acquired.empty());

    // Its control parameters carry the life cycle it was given.
    const APDUResponse control = card(controlQuery(0x12));
    const Bytes field = {0x8A, 0x01, 0x03};
    EXPECT_NE(std::search(control.data.begin(), control.data.end(), field.begin(), field.end()), control.data.end());
}

// ---------------------------------------------------------------------------
// Access conditions as the card itself decides them.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, ConditionIsMetByAnIdentifierAcquiredInScope)
{
    auto card = measuredShapeBCard();

    EXPECT_TRUE(card.satisfied(0x00, kApplicationDf));
    EXPECT_FALSE(card.satisfied(0xFF, kApplicationDf));
    EXPECT_FALSE(card.satisfied(0x06, kApplicationDf));

    // Acquired in the root: met for an object below it, unless the condition
    // asks for the object's own DF.
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_TRUE(card.satisfied(0x06, kApplicationDf));
    EXPECT_FALSE(card.satisfied(0x86, kApplicationDf));
    EXPECT_TRUE(card.satisfied(0x86, kMf));

    // Acquired below, under the global reference that reaches the PIN of the
    // root from there: not met for an object of the root or of a sibling DF.
    ASSERT_EQ(send(card, selectApplication()), 0x9000);
    ASSERT_EQ(send(card, verify(0x06, kUserPin)), 0x9000);
    EXPECT_TRUE(card.satisfied(0x06, kApplicationDf));
    EXPECT_FALSE(card.satisfied(0x06, kMf));
    EXPECT_FALSE(card.satisfied(0x06, kSignatureDf));
    // The PIN lives in the root: presenting it here does not make it an
    // authentication of this DF's own.
    EXPECT_FALSE(card.satisfied(0x86, kApplicationDf));

    // A PIN of the DF itself, presented in it, is.
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_TRUE(card.satisfied(0xAC, kSignatureDf));
    // An identifier a test put there names no PIN, so none of this DF.
    card.acquired.insert({kSignatureDf, 0x55});
    EXPECT_TRUE(card.satisfied(0x55, kSignatureDf));
    EXPECT_FALSE(card.satisfied(0xD5, kSignatureDf));

    // Identifiers that are none: deferred and reserved values.
    for (const std::uint8_t reserved : {0x7D, 0x7E, 0x7F, 0x80, 0xFE})
        EXPECT_FALSE(card.satisfied(reserved, kApplicationDf)) << std::hex << int{reserved};
}

TEST(ScriptedSdoCard, AuthenticationStateIsMetByAnyOfItsReferences)
{
    auto card = measuredShapeBCard();

    // 29 in the signature DF: the signature PIN in either mode, or the
    // unblocking code.
    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    EXPECT_TRUE(card.satisfied(0x29, kSignatureDf));
    // 2C is the signature PIN alone: the unblocking code does not meet it.
    EXPECT_FALSE(card.satisfied(0x2C, kSignatureDf));

    // The state is defined in the signature DF and nowhere else.
    EXPECT_FALSE(card.satisfied(0x29, kMf));
    EXPECT_FALSE(card.satisfied(0x29, kApplicationDf));
}

TEST(ScriptedSdoCard, AuthenticationStateCountsOnlyWhatWasAcquiredInItsOwnDf)
{
    auto card = measuredShapeBCard();

    // The unblocking code presented in the root, then the signature DF
    // entered: the state there does not see it.
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kPukRef, kPuk)), 0x9000);
    ASSERT_EQ(send(card, select(kSignatureDf)), 0x9000);
    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
}

TEST(ScriptedSdoCard, AuthenticationStateOfNoneIsMetUntilOneIsAcquired)
{
    auto card = measuredShapeBCard();

    // 27 in the root: neither password of the contactless set-up presented.
    EXPECT_TRUE(card.satisfied(0x27, kMf));
    EXPECT_FALSE(card.satisfied(0x10, kMf));
    card.acquired.insert({kMf, 0x02});
    EXPECT_FALSE(card.satisfied(0x27, kMf));
    EXPECT_TRUE(card.satisfied(0x10, kMf));
}

TEST(ScriptedSdoCard, AuthenticationStateThatNamesNothingGrantsNothing)
{
    auto card = measuredShapeBCard();
    // Both operations over no reference at all: neither is "always".
    card.object(kMf, 0x10).crts.clear();
    card.object(kMf, 0x2D).crts.clear();

    EXPECT_FALSE(card.satisfied(0x10, kMf));
    EXPECT_FALSE(card.satisfied(0x27, kMf));
}

TEST(ScriptedSdoCard, AuthenticationStateWithAPreconditionNeedsIt)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    ASSERT_TRUE(card.satisfied(0x29, kSignatureDf));

    // Something required first that nobody holds.
    card.setAcl(kSignatureDf, 0x29, {0xFF, 0x43, 0xFF, 0x00, 0xFF});
    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
    // Something that must be absent and is held.
    card.setAcl(kSignatureDf, 0x29, {0xFF, 0x00, 0x03, 0x00, 0xFF});
    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
    // An operation the card does not know.
    card.setAcl(kSignatureDf, 0x29, {0xFF, 0x00, 0xFF, 0x00, 0xFF});
    card.object(kSignatureDf, 0x29).operation = 0x55;
    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
}

TEST(ScriptedSdoCard, RemovedAuthenticationStateLeavesItsConditionUnmet)
{
    auto card = measuredShapeBCard();
    card.removeAuthState(kSignatureDf, 0x29);
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    EXPECT_FALSE(card.satisfied(0x29, kSignatureDf));
    EXPECT_EQ(send(card, controlQuery(0x29)), 0x6A88);
}

// ---------------------------------------------------------------------------
// CHANGE REFERENCE DATA.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, ChangeWithoutTheChangeRightIsRefusedAndCostsNoTry)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x2C);
}

TEST(ScriptedSdoCard, ChangeAfterVerifyTakesThePinOutOfTransportMode)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);

    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x9000);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kNewValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x00);

    // The usage parameters now say "not in transport mode".
    EXPECT_EQ(card(usageQuery(0x12)).data, (Bytes{0x70, 0x10, 0xBF, 0x80, 0x12, 0x0C, 0x7F, 0x41, 0x09, //
                                                  0x40, 0x01, 0x00, 0x80, 0x01, 0x06, 0x81, 0x01, 0x06}));

    // The change took away what the old value had granted and granted
    // nothing new: the PIN's own identifier comes only from presenting the
    // new value.
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(send(card, verifyStatus(kSignaturePinRef)), 0x63C3);
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x63C2);
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kNewValue)), 0x9000);
    EXPECT_TRUE(holds(card, kSignatureDf, 0x22));
}

TEST(ScriptedSdoCard, ChangeCarryingTheOldValueNeedsTheChangeRightAndTheOldValue)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    const Bytes oldAndNew = bytes(kTransportValue) + bytes(kNewValue);

    // The right old value without the right to change.
    EXPECT_EQ(send(card, change(0x00, kSignaturePinRef, oldAndNew)), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));

    // The right to change with a wrong old value: a failed presentation.
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_EQ(send(card, change(0x00, kSignaturePinRef, bytes("99999") + bytes(kNewValue))), 0x63C2);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 2);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));

    // The failed presentation took the right to change away with it.
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(send(card, change(0x00, kSignaturePinRef, oldAndNew)), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 2);

    // Both, the PIN presented again.
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_EQ(send(card, change(0x00, kSignaturePinRef, oldAndNew)), 0x9000);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kNewValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x00);
}

TEST(ScriptedSdoCard, ChangeOfTheUserPinIsRefusedBecauseNothingGrantsItsCondition)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);

    // Its change condition names an identifier no readable object defines.
    EXPECT_EQ(send(card, change(0x01, kUserPinRef, bytes(kNewValue))), 0x6982);
    EXPECT_EQ(card.pin(kUserPinRef).value, bytes(kUserPin));

    // A test that needs the change to pass gives the PIN a condition it meets.
    card.setAcl(kMf, 0x06, {0x00, 0x06, 0x13, 0x00, 0x0C});
    EXPECT_EQ(send(card, change(0x01, kUserPinRef, bytes(kNewValue))), 0x9000);
    EXPECT_EQ(card.pin(kUserPinRef).value, bytes(kNewValue));
}

TEST(ScriptedSdoCard, ChangeToAValueOfAnotherLengthIsRefused)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);

    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes("1357"))), ScriptedSdoCard::kValueLengthRefused);
    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes("13579024"))), ScriptedSdoCard::kValueLengthRefused);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x2C);
}

TEST(ScriptedSdoCard, ChangeInAFormTheCardDoesNotKnowIsRefused)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);

    EXPECT_EQ(send(card, change(0x02, kSignaturePinRef, bytes(kNewValue))), 0x6A86);
    EXPECT_EQ(send(card, change(0x01, 0xA6, bytes(kNewValue))), 0x6A88);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
}

// ---------------------------------------------------------------------------
// RESET RETRY COUNTER.
// ---------------------------------------------------------------------------

// Measured on the card: a reset of a PIN whose tries are all left is
// accepted, spends the use of the unblocking code, and leaves the count of
// unblocks as it was.
TEST(ScriptedSdoCard, ResetOverFullTriesSpendsNoUnblock)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);

    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    EXPECT_EQ(send(card, reset(0x03, kSignaturePinRef)), 0x9000);

    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 20);
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 29);
}

// Not measured: that a reset which gives tries back spends one unblock. The
// fake keeps the count the card documents until it is.
TEST(ScriptedSdoCard, ResetWithTheUnblockRightRestoresTheTriesAndSpendsOneUnblock)
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    enter(card, kSignatureDf);

    // Without the right: nothing moves.
    EXPECT_EQ(send(card, reset(0x03, kSignaturePinRef)), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 20);

    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    EXPECT_EQ(send(card, reset(0x03, kSignaturePinRef)), 0x9000);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 19);
    // The value is the one it had, and it is still in transport mode.
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x2C);
}

TEST(ScriptedSdoCard, ResetWithANewValueNeedsTheChangeRightToo)
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    // The unblocking code meets the unblock condition and not the change one.
    EXPECT_EQ(send(card, reset(0x02, kSignaturePinRef, bytes(kNewValue))), ScriptedSdoCard::kChangeRightMissing);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 20);

    // Without the unblock right the answer is the plain refusal.
    ASSERT_EQ(send(card, selectApplication()), 0x9000);
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, reset(0x02, kSignaturePinRef, bytes(kNewValue))), 0x6982);

    // With a change condition the unblocking code meets, the value is set.
    card.setAcl(kSignatureDf, 0x12, {0x00, 0x29, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05});
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    EXPECT_EQ(send(card, reset(0x02, kSignaturePinRef, bytes(kNewValue))), 0x9000);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kNewValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    // Not measured: the fake's count for a reset that gives tries back.
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 19);
}

TEST(ScriptedSdoCard, ResetCarryingTheUnblockingCodeInItsDataIsNotUnderstood)
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    EXPECT_EQ(send(card, reset(0x00, kSignaturePinRef, bytes(kPuk) + bytes(kNewValue))), 0x6A86);
    EXPECT_EQ(send(card, reset(0x01, kSignaturePinRef, bytes(kPuk))), 0x6A86);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 20);
    EXPECT_EQ(card.pin(kPukRef).retriesLeft, 5);
}

TEST(ScriptedSdoCard, ResetWithNoUnblockLeftIsRefused)
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    card.exhaustUnblocks(kSignaturePinRef);
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    EXPECT_EQ(send(card, reset(0x03, kSignaturePinRef)), ScriptedSdoCard::kNoUnblockLeft);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
    EXPECT_EQ(card.pin(kSignaturePinRef).unblocksLeft, 0);
}

TEST(ScriptedSdoCard, ResetWithoutANewValueCarriesNoData)
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    EXPECT_EQ(send(card, reset(0x03, kSignaturePinRef, bytes(kNewValue))), 0x6700);
    EXPECT_EQ(send(card, reset(0x02, kSignaturePinRef)), 0x6700);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
}

// ---------------------------------------------------------------------------
// INS 44: two commands under one instruction.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, FileActivationIsAcceptedAndChangesNoObject)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);

    // CLA 00 is the command for files, whatever else it carries.
    EXPECT_EQ(send(card, apdu(0x00, 0x44, 0x00, 0x07, {0x00, 0x46})), 0x9000);
    EXPECT_EQ(send(card, apdu(0x00, 0x44, 0x00, 0x00)), 0x9000);
    EXPECT_EQ(send(card, apdu(0x00, 0x44, 0x00, 0x07, {0x00, 0x4A})), 0x9000);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x04);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x03);
    EXPECT_FALSE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, DeactivatedKeyIsActivatedOnlyWithTheActivationRight)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    // Nothing acquired.
    EXPECT_EQ(send(card, activateObject(0x46)), 0x6982);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x04);

    // The PIN in transport mode grants another identifier than the key asks.
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    EXPECT_EQ(send(card, activateObject(0x46)), 0x6982);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x04);

    // Out of transport mode and presented again, it grants the one it asks.
    ASSERT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x9000);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kNewValue)), 0x9000);
    EXPECT_EQ(send(card, activateObject(0x46)), 0x9000);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x05);
    EXPECT_FALSE(card.touchedInitializingObject);

    // The control parameters follow.
    const APDUResponse control = card(controlQuery(0x46));
    const Bytes field = {0x8A, 0x01, 0x05};
    EXPECT_NE(std::search(control.data.begin(), control.data.end(), field.begin(), field.end()), control.data.end());

    // Already active: the command has nothing to do.
    EXPECT_EQ(send(card, activateObject(0x46)), ScriptedSdoCard::kObjectNotDeactivated);
}

TEST(ScriptedSdoCard, InitializingKeyIsActivatedUncheckedAndTheCardRemembersIt)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    // No right acquired at all: the card does not ask for one.
    EXPECT_EQ(send(card, activateObject(0x4A)), 0x9000);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x05);
    EXPECT_TRUE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, ObjectActivationOfAnIdentifierTheCurrentDfDoesNotHoldIsFileNotFound)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    // Nobody put it there: the two commands answer differently.
    EXPECT_EQ(send(card, activateObject(0x7A)), 0x6A82);
    EXPECT_EQ(send(card, controlQuery(0x7A)), 0x6A88);
    // A key of another DF.
    EXPECT_EQ(send(card, activateObject(0x47)), 0x6A82);
    // An identifier of another class.
    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x00, 0x07, {0x30, 0x46})), 0x6A82);
    // A PIN is not a key.
    EXPECT_EQ(send(card, activateObject(0x19)), 0x6A82);
    EXPECT_EQ(card.object(kSignatureDf, 0x19).lifeCycle, 0x03);

    // The key from the DF beside it.
    enter(card, kApplicationDf);
    EXPECT_EQ(send(card, activateObject(0x46)), 0x6A82);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x04);
    EXPECT_FALSE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, ObjectActivationInAnotherShapeIsRefused)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);

    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x00, 0x06, {0x00, 0x4A})), 0x6A86);
    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x01, 0x07, {0x00, 0x4A})), 0x6A86);
    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x00, 0x07, {0x4A})), 0x6700);
    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x00, 0x07)), 0x6700);
    EXPECT_EQ(send(card, apdu(0x80, 0x44, 0x00, 0x07, {0x00, 0x00, 0x4A})), 0x6700);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x03);
    EXPECT_FALSE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, KeyWithoutALifeCycleIsNotActivated)
{
    auto card = measuredShapeBCard();
    ASSERT_EQ(send(card, selectApplication()), 0x9000);

    EXPECT_EQ(send(card, activateObject(0x47)), ScriptedSdoCard::kObjectNotDeactivated);
    EXPECT_FALSE(card.object(kApplicationDf, 0x47).lifeCycle.has_value());
}

// ---------------------------------------------------------------------------
// The two diagnostic sequences.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, VerifyThenReadOfAClosedObject)
{
    auto card = measuredShapeBCard();
    // One of the root's closed objects made to open once the user PIN has
    // been presented. What it then shows is made up: nobody has read it.
    ScriptedSdoCard::Object made;
    made.kind = ScriptedSdoCard::Kind::AuthState;
    made.orf = 0x05;
    made.type = {0x10, 0x43};
    made.authId = 0x13;
    made.operation = 0x0C;
    made.crts = {{0xA4, 0x08, 0x00, 0x06}};
    made.acl = {0xFF, 0x00, 0xFF, 0x00, 0xFF};
    card.objects[kMf][0x05] = made;
    card.closeObjectUntil(kMf, 0x05, 0x06);

    enter(card, kMf);
    EXPECT_EQ(send(card, controlQuery(0x05)), 0x6982);

    EXPECT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    const APDUResponse opened = card(controlQuery(0x05));
    EXPECT_EQ(opened.statusWord(), 0x9000);
    EXPECT_EQ(opened.data,
              (Bytes{0x70, 0x1B, 0xBF, 0x80, 0x05, 0x17, 0x62, 0x15, 0x82, 0x08, 0x10, 0x43, 0x13, 0x0C, 0xA4,
                     0x08, 0x00, 0x06, 0x83, 0x02, 0x00, 0x05, 0x86, 0x05, 0xFF, 0x00, 0xFF, 0x00, 0xFF}));

    // Its neighbours stay closed whatever was presented.
    EXPECT_EQ(send(card, controlQuery(0x21)), 0x6982);
}

// From the signature DF the unblocking code is not found under its own
// reference, and nothing is spent; under its global reference it is
// presented, and what it grants is acquired there.
TEST(ScriptedSdoCard, PukVerifiedFromAnotherDf)
{
    auto card = measuredShapeBCard();

    EXPECT_EQ(send(card, select(kMf)), 0x9000);
    EXPECT_EQ(send(card, select(kSignatureDf)), 0x9000);
    EXPECT_EQ(send(card, verify(kPukRef, kPuk)), 0x6A88);
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 30);
    EXPECT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    EXPECT_TRUE(holds(card, kSignatureDf, 0x03));
    EXPECT_EQ(card.acquired.size(), 1u);
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 29);
    EXPECT_EQ(card.pin(kPukRef).usesMax, 30);
    EXPECT_EQ(card.pin(kPukRef).retriesLeft, 5);
}

// ---------------------------------------------------------------------------
// The log, the tree, and what a test can make the card do.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, LogCarriesEveryCommandByValue)
{
    auto card = measuredShapeBCard();

    std::vector<APDUCommand> sent = {select(kMf),
                                     select(kSignatureDf),
                                     controlQuery(0x12),
                                     verify(kSignaturePinRef, kWrongValue),
                                     change(0x01, kSignaturePinRef, bytes(kNewValue)),
                                     reset(0x03, kSignaturePinRef),
                                     activateObject(0x46),
                                     apdu(0x00, 0x88, 0x00, 0x00, {0x01})};
    for (const auto& cmd : sent)
        (void)card(cmd);
    // What the caller does to its own copies afterwards is not the card's.
    const auto copies = sent;
    for (auto& cmd : sent)
        std::ranges::fill(cmd.data, std::uint8_t{0xEE});

    ASSERT_EQ(card.log.size(), copies.size());
    for (std::size_t i = 0; i < copies.size(); ++i) {
        EXPECT_EQ(card.log[i].cla, copies[i].cla) << i;
        EXPECT_EQ(card.log[i].ins, copies[i].ins) << i;
        EXPECT_EQ(card.log[i].p1, copies[i].p1) << i;
        EXPECT_EQ(card.log[i].p2, copies[i].p2) << i;
        EXPECT_EQ(card.log[i].data, copies[i].data) << i;
        EXPECT_EQ(card.log[i].hasLe, copies[i].hasLe) << i;
    }
}

TEST(ScriptedSdoCard, CommandTheCardDoesNotModelIsNotSupported)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    EXPECT_EQ(send(card, apdu(0x00, 0x88, 0x00, 0x00, {0x01})), 0x6D00);
    // The PIN commands and the query in another class.
    EXPECT_EQ(send(card, apdu(0x80, 0x20, 0x00, kUserPinRef, bytes(kUserPin))), 0x6E00);
    EXPECT_EQ(send(card, apdu(0x84, 0x44, 0x00, 0x07, {0x00, 0x46})), 0x6E00);
    EXPECT_TRUE(card.acquired.empty());
}

TEST(ScriptedSdoCard, FilesSitInATreeUnderTheirDf)
{
    auto card = measuredShapeBCard();

    // The application's files are reached through it, by AID or by path.
    ASSERT_EQ(send(card, selectApplication()), 0x9000);
    ASSERT_EQ(send(card, select(0x5032)), 0x9000);
    const APDUResponse tokenInfo = card(apdu(0x00, 0xB0, 0x00, 0x00, {}, true));
    EXPECT_EQ(tokenInfo.statusWord(), 0x9000);
    const std::string label = "PKCS15 eID";
    EXPECT_NE(std::search(tokenInfo.data.begin(), tokenInfo.data.end(), label.begin(), label.end()),
              tokenInfo.data.end());
    EXPECT_EQ(card.currentDf(), kApplicationDf);

    // From one file of a DF to the next.
    EXPECT_EQ(send(card, select(0x4408)), 0x9000);
    EXPECT_EQ(card.currentDf(), kApplicationDf);

    // A DF beside the current one is reached through the root only.
    EXPECT_EQ(send(card, select(kSignatureDf)), 0x6A82);
    EXPECT_EQ(send(card, select(kMf)), 0x9000);
    EXPECT_EQ(send(card, select(0x5032)), 0x6A82);
    EXPECT_EQ(send(card, select(kSignatureDf)), 0x9000);
    EXPECT_EQ(card.currentDf(), kSignatureDf);
}

TEST(ScriptedSdoCard, FreshCardStartsInTheRoot)
{
    auto card = measuredShapeBCard();

    EXPECT_EQ(card.currentDf(), kMf);
    EXPECT_EQ(send(card, controlQuery(0x06)), 0x9000);
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_FALSE(card.touchedInitializingObject);
    EXPECT_FALSE(card.strictSelect);
}

TEST(ScriptedSdoCard, RefuseNextAnswersOnceAndChangesNothing)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    card.refuseNext(0x20, 0x6A88);

    // Another instruction passes untouched.
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x9000);
    // The refused one: the right value, and nothing is granted or counted.
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x6A88);
    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
    // Once.
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);

    card.refuseNext(0x24, 0x6982);
    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    EXPECT_EQ(card.pin(kSignaturePinRef).transportAuthId, 0x2C);

    card.refuseNext(0x44, 0x6985);
    EXPECT_EQ(send(card, activateObject(0x4A)), 0x6985);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x03);
    EXPECT_FALSE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, DropAfterMakesTheNextCommandThrowOnce)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    card.dropAfter(0x20);

    // Commands before the named one, and the named one itself, are answered.
    EXPECT_EQ(send(card, controlQuery(0x12)), 0x9000);
    EXPECT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    // The one after it never gets an answer, and does nothing.
    EXPECT_THROW((void)card(change(0x01, kSignaturePinRef, bytes(kNewValue))), std::runtime_error);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
    // It was sent all the same: the log has it.
    ASSERT_FALSE(card.log.empty());
    EXPECT_EQ(card.log.back().ins, 0x24);

    // The card answers again afterwards, with what it held.
    EXPECT_EQ(send(card, verifyStatus(kSignaturePinRef)), 0x9000);
    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x9000);
}

TEST(ScriptedSdoCard, DropAfterReachesASelect)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);
    card.dropAfter(0x20);

    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    EXPECT_THROW((void)card(selectApplication()), std::runtime_error);
    // The SELECT that never arrived forgot nothing.
    EXPECT_TRUE(holds(card, kMf, 0x06));
    EXPECT_EQ(card.currentDf(), kMf);
}

TEST(ScriptedSdoCard, SettersChangeWhatTheCardAnswers)
{
    auto card = measuredShapeBCard();

    card.setRetries(kUserPinRef, 1);
    enter(card, kMf);
    EXPECT_EQ(send(card, verifyStatus(kUserPinRef)), 0x63C1);

    card.setKeyLcs(0x05);
    EXPECT_EQ(card.object(kSignatureDf, 0x46).lifeCycle, 0x05);
    card.setKeyLcs(0x04, 0x4A);
    EXPECT_EQ(card.object(kSignatureDf, 0x4A).lifeCycle, 0x04);
    card.setKeyLcs(std::nullopt);
    EXPECT_FALSE(card.object(kSignatureDf, 0x46).lifeCycle.has_value());

    card.setPinLcs(kSignaturePinRef, 0x0F);
    EXPECT_EQ(card.pin(kSignaturePinRef).lifeCycle, 0x0F);

    // An activation condition the user PIN meets, on the spare key now
    // deactivated.
    card.setAcl(kSignatureDf, 0x4A, {0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x43, 0xFF, 0xFF, 0x06});
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);
    ASSERT_EQ(send(card, select(kSignatureDf)), 0x9000);
    EXPECT_EQ(send(card, activateObject(0x4A)), 0x9000);
    EXPECT_FALSE(card.touchedInitializingObject);
}

TEST(ScriptedSdoCard, SetterNamingAnObjectTheCardDoesNotHoldFailsTheTest)
{
    auto card = measuredShapeBCard();

    EXPECT_THROW(card.blockPin(0xA6), std::logic_error);
    EXPECT_THROW(card.setKeyLcs(0x05, 0x7A), std::logic_error);
    EXPECT_THROW(card.setAcl(kApplicationDf, 0x12, {0x00}), std::logic_error);
    EXPECT_THROW(card.closeObject(kMf, 0x7A), std::logic_error);
    EXPECT_THROW(card.removeAuthState(kApplicationDf, 0x29), std::logic_error);
}

// ---------------------------------------------------------------------------
// In the shared rig.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, SitsInTheSharedRig)
{
    using LibreSCRS::SmartCard::Internal::PCSCConnection;
    auto rig = LibreSCRS::TestSupport::makeRig<ScriptedSdoCard>(
        "Scripted SDO Reader (rig)", {}, {},
        [](const std::shared_ptr<ScriptedSdoCard>& card, PCSCConnection&) { *card = measuredShapeBCard(); });
    auto& connection = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);

    const auto selected = connection.transmit(select(kMf));
    ASSERT_TRUE(selected.has_value());
    EXPECT_EQ(selected->statusWord(), 0x9000);
    const auto answered = connection.transmit(controlQuery(0x06));
    ASSERT_TRUE(answered.has_value());
    EXPECT_EQ(answered->statusWord(), 0x9000);

    // The rig's card is the one that answered, and a test still reaches it.
    ASSERT_EQ(rig.card->log.size(), 2u);
    EXPECT_EQ(rig.card->log.back().ins, 0xCB);
    rig.card->blockPin(kUserPinRef);
    const auto blocked = connection.transmit(verifyStatus(kUserPinRef));
    ASSERT_TRUE(blocked.has_value());
    EXPECT_EQ(blocked->statusWord(), 0x6983);
}

// ---------------------------------------------------------------------------
// The refusing choices.
// ---------------------------------------------------------------------------

TEST(ScriptedSdoCard, FailedPresentationTakesAwayWhatThePinHadGranted)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    ASSERT_EQ(card.acquired.size(), 2u);

    EXPECT_EQ(send(card, verify(kSignaturePinRef, kWrongValue)), 0x63C2);
    // Its own grant is gone; what another PIN granted stays.
    EXPECT_FALSE(holds(card, kSignatureDf, 0x2C));
    EXPECT_TRUE(holds(card, kSignatureDf, 0x03));
    EXPECT_EQ(send(card, change(0x01, kSignaturePinRef, bytes(kNewValue))), 0x6982);
    EXPECT_EQ(card.pin(kSignaturePinRef).value, bytes(kTransportValue));
}

TEST(ScriptedSdoCard, WrongVerifySpendsAUseToo)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);

    EXPECT_EQ(send(card, verify(kPukRef, "0000000000")), 0x63C4);
    EXPECT_EQ(card.pin(kPukRef).retriesLeft, 4);
    EXPECT_EQ(card.pin(kPukRef).usesLeft, 29);
}

// A reference with bit 8 set names a PIN of the current DF only; the same
// reference with bit 8 clear names the PIN of the root, from any DF. The
// answers to a status question measured on the card, from each DF.
TEST(ScriptedSdoCard, ReferenceResolvesAsTheCardResolvesIt)
{
    auto card = measuredShapeBCard();
    struct Asked
    {
        std::uint8_t reference;
        std::uint16_t sw;
    };
    const auto askAll = [&](std::initializer_list<Asked> asked) {
        for (const auto& a : asked) {
            SCOPED_TRACE(static_cast<unsigned>(a.reference));
            EXPECT_EQ(send(card, verifyStatus(a.reference)), a.sw);
        }
    };

    enter(card, kMf);
    askAll({{0x86, 0x63C3}, {0x06, 0x63C3}, {0x93, 0x63C5}, {0x13, 0x63C5}, {0x92, 0x6A88}, {0x12, 0x6A88}});
    enter(card, kSignatureDf);
    askAll({{0x86, 0x6A88}, {0x06, 0x63C3}, {0x93, 0x6A88}, {0x13, 0x63C5}, {0x92, 0x63C3}, {0x12, 0x6A88}});
    ASSERT_EQ(send(card, selectApplication()), 0x9000);
    askAll({{0x86, 0x6A88}, {0x06, 0x63C3}, {0x93, 0x6A88}, {0x13, 0x63C5}, {0x92, 0x6A88}, {0x12, 0x6A88}});

    // A reference with other bits names nothing, nor do the commands under it.
    enter(card, kMf);
    EXPECT_EQ(send(card, verify(0xC6, kUserPin)), 0x6A88);
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, verify(0x12, kTransportValue)), 0x6A88);
    EXPECT_EQ(send(card, change(0x01, 0x12, bytes(kNewValue))), 0x6A88);
    EXPECT_EQ(send(card, reset(0x03, 0x12)), 0x6A88);
    // A spare PIN the directory does not name has no reference at all.
    EXPECT_EQ(send(card, verifyStatus(0x99)), 0x6A88);
    EXPECT_EQ(send(card, verifyStatus(0x19)), 0x6A88);

    EXPECT_TRUE(card.acquired.empty());
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 3);
    EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 3);
}

// A PIN whose own reference has bit 8 clear is found as one with it set:
// under either form in its own DF, the root, and under the global form from
// below it.
// What the unblocking code grants in the signature DF, if nothing takes it
// away, is seen only from there. The card is left in the application by file
// identifiers, which in this fake clear nothing (the selection by name would
// be the clear itself): asked from there, the surviving grant reads as a count
// of tries all the same; asked in the signature DF, entered from the root, it
// reads as verified. The question after a step that presents the code is
// therefore asked there.
TEST(ScriptedSdoCard, AGrantThatSurvivedIsSeenOnlyWhereItWasAcquired)
{
    auto card = measuredShapeBCard();
    // The ask that finds the grant spends a use; this test is about that ask.
    card.statusAsks.expected = true;
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kPukFromBelowTheRoot, kPuk)), 0x9000);

    enter(card, kApplicationDf);
    ASSERT_TRUE(holds(card, kSignatureDf, 0x03)) << "rig: leaving the DF took the grant away itself";
    EXPECT_EQ(send(card, verifyStatus(kPukFromBelowTheRoot)), 0x63C5) << "asked from another DF";

    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, verifyStatus(kPukFromBelowTheRoot)), 0x9000) << "asked where it was acquired";
}

TEST(ScriptedSdoCard, PinRecordedWithBit8ClearIsFound)
{
    auto card = measuredShapeBCard();
    card.pin(kPukRef).reference = kPukFromBelowTheRoot;

    enter(card, kMf);
    EXPECT_EQ(send(card, verifyStatus(kPukFromBelowTheRoot)), 0x63C5);
    EXPECT_EQ(send(card, verifyStatus(kPukRef)), 0x63C5);
    enter(card, kSignatureDf);
    EXPECT_EQ(send(card, verifyStatus(kPukFromBelowTheRoot)), 0x63C5);
    EXPECT_EQ(send(card, verifyStatus(kPukRef)), 0x6A88);
}

// Measured: the user PIN carries no unblock count, and once blocked the
// unblocking code gave it its tries back, with a new value too.
TEST(ScriptedSdoCard, PinWithoutAnUnblockCountIsUnblocked)
{
    auto card = measuredShapeBCard();
    card.defineTheUserPinConditionUnseen();
    card.blockPin(kUserPinRef);
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kPukRef, kPuk)), 0x9000);
    ASSERT_FALSE(card.pin(kUserPinRef).unblocksLeft.has_value());

    EXPECT_EQ(send(card, reset(0x03, kUserPinRef)), 0x9000);
    EXPECT_EQ(card.pin(kUserPinRef).retriesLeft, 3);
    EXPECT_FALSE(card.pin(kUserPinRef).unblocksLeft.has_value());
}

TEST(ScriptedSdoCard, SelectByAnotherAidFindsNothingAndForgetsNothing)
{
    auto card = measuredShapeBCard();
    enter(card, kMf);
    ASSERT_EQ(send(card, verify(kUserPinRef, kUserPin)), 0x9000);

    EXPECT_EQ(send(card, apdu(0x00, 0xA4, 0x04, 0x0C, {0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01})), 0x6A82);
    // The refusal was for that command: the card is as it was the moment it answered.
    EXPECT_TRUE(card.selectAidSucceeds);
    EXPECT_TRUE(holds(card, kMf, 0x06));
    EXPECT_EQ(card.currentDf(), kMf);

    // The application's own AID still answers, and a card told to refuse it
    // still refuses.
    EXPECT_EQ(send(card, selectApplication()), 0x9000);
    EXPECT_EQ(card.currentDf(), kApplicationDf);
    card.selectAidSucceeds = false;
    EXPECT_EQ(send(card, apdu(0x00, 0xA4, 0x04, 0x0C, {0xA0, 0x00})), 0x6A82);
    EXPECT_EQ(send(card, selectApplication()), 0x6A82);
}

TEST(ScriptedSdoCard, ForgottenAuthenticationLeavesNoPinBehindItsIdentifier)
{
    auto card = measuredShapeBCard();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    ASSERT_TRUE(card.satisfied(0xAC, kSignatureDf));

    // Forgotten by SELECT by AID: the same identifier put back by a test has
    // no PIN of the DF behind it.
    ASSERT_EQ(send(card, selectApplication()), 0x9000);
    card.acquired.insert({kSignatureDf, 0x2C});
    EXPECT_TRUE(card.satisfied(0x2C, kSignatureDf));
    EXPECT_FALSE(card.satisfied(0xAC, kSignatureDf));

    // Forgotten by a failed presentation: the same.
    card.acquired.clear();
    enter(card, kSignatureDf);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kWrongValue)), 0x63C2);
    ASSERT_TRUE(card.acquired.empty());
    card.acquired.insert({kSignatureDf, 0x2C});
    EXPECT_FALSE(card.satisfied(0xAC, kSignatureDf));

    // And by strict SELECT.
    card.acquired.clear();
    card.strictSelect = true;
    ASSERT_EQ(send(card, verify(kSignaturePinRef, kTransportValue)), 0x9000);
    ASSERT_EQ(send(card, select(kSignatureDf)), 0x6A82);
    card.acquired.insert({kSignatureDf, 0x2C});
    EXPECT_FALSE(card.satisfied(0xAC, kSignatureDf));
}
