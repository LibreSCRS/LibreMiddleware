// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "sdo_conditions.h"
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <set>
#include <utility>
#include <vector>

using LibreSCRS::pkcs15::ConditionKind;
using LibreSCRS::pkcs15::resolveCondition;
using LibreSCRS::pkcs15::ResolvedCondition;
using ::pkcs15::SdoObject;

namespace {

using Bytes = std::vector<std::uint8_t>;
using Crt = std::array<std::uint8_t, 4>;

const Bytes kMf = {};
const Bytes kSignatureDf = {0x0D, 0xF5};
const Bytes kOtherDf = {0x50, 0x15};

// Positions in card().pins; a grant names a PIN by them.
constexpr std::size_t kUserPin = 0;
constexpr std::size_t kUnblockingCode = 1;
constexpr std::size_t kSignaturePin = 2;

/// A PIN whose usage part was read; @p transportAuthId empty: it names no transport identifier.
SdoObject pin(Bytes df, std::uint8_t authId, std::optional<std::uint8_t> transportAuthId = std::nullopt)
{
    SdoObject o;
    o.df = std::move(df);
    o.type = 0x1041;
    o.authId = authId;
    o.usage = SdoObject::PinUsage{.transportAuthId = transportAuthId, .minLength = {}, .maxLength = {}};
    return o;
}

Crt userReference(std::uint8_t authId)
{
    return {0xA4, 0x08, 0x00, authId};
}

/// An authentication-state object; the default rule carries no precondition.
SdoObject authState(Bytes df, std::uint8_t defines, std::uint8_t operation, std::vector<Crt> crts,
                    Bytes acl = {0xFF, 0x00, 0xFF, 0x00, 0xFF})
{
    SdoObject o;
    o.df = std::move(df);
    o.type = 0x1043;
    o.authId = defines;
    o.operation = operation;
    o.crts = std::move(crts);
    o.acl = std::move(acl);
    return o;
}

SdoObject anyOf(std::uint8_t defines, std::initializer_list<std::uint8_t> references)
{
    std::vector<Crt> crts;
    for (const auto r : references)
        crts.push_back(userReference(r));
    return authState(kSignatureDf, defines, 0x0C, std::move(crts));
}

struct Card
{
    std::vector<SdoObject> pins;
    std::vector<SdoObject> authStates;
};

/// The measured layout: two PINs in the MF, the signature PIN (with a transport identifier) and the two
/// definitions that name it in the signature DF.
Card card()
{
    return {.pins = {pin(kMf, 0x06), pin(kMf, 0x03), pin(kSignatureDf, 0x22, 0x2C)},
            .authStates = {anyOf(0x2C, {0x22}), anyOf(0x29, {0x22, 0x03, 0x2C})}};
}

using Grants = std::set<std::pair<std::size_t, bool>>;
constexpr bool kNormal = false;
constexpr bool kTransport = true;

Grants grants(const ResolvedCondition& r)
{
    Grants out;
    for (const auto& g : r.pins)
        out.emplace(g.pin, g.transportMode);
    // A grant listed twice would be lost in the set; the caller counts on one entry per (PIN, mode).
    EXPECT_EQ(out.size(), r.pins.size());
    return out;
}

void expectUnresolved(const ResolvedCondition& r)
{
    EXPECT_EQ(r.kind, ConditionKind::Unresolved);
    EXPECT_TRUE(r.pins.empty());
    EXPECT_FALSE(r.otherAuthentication);
    EXPECT_FALSE(r.unreadReference);
}

ResolvedCondition resolve(std::uint8_t condition, const Bytes& df, const Card& c)
{
    return resolveCondition(condition, df, c.pins, c.authStates);
}

} // namespace

TEST(SdoCondition, ZeroIsAlways)
{
    const auto r = resolve(0x00, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Always);
    EXPECT_TRUE(r.pins.empty());
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, AllOnesIsNever)
{
    const auto r = resolve(0xFF, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Never);
    EXPECT_TRUE(r.pins.empty());
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, DeferredAndReservedValuesAreUnresolved)
{
    for (const std::uint8_t c : {0x7E, 0x7D, 0x7F, 0x80, 0xFE}) {
        SCOPED_TRACE(c);
        // A PIN and a definition that would answer the value if it were read as an identifier.
        const auto id = static_cast<std::uint8_t>(c & 0x7F);
        Card k = card();
        k.pins.push_back(pin(kSignatureDf, id, id));
        k.authStates.push_back(anyOf(id, {0x22}));
        expectUnresolved(resolve(c, kSignatureDf, k));
    }
}

TEST(SdoCondition, PinsOwnIdentifierIsGrantedInNormalModeOnly)
{
    const auto r = resolve(0x22, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}}));
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, TransportIdentifierIsGrantedInTransportModeAndThroughItsDefinitionInNormalMode)
{
    const auto r = resolve(0x2C, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kTransport}, {kSignaturePin, kNormal}}));
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, DefinitionOverThreeIdentifiersNamesThePinInBothModesAndTheCodeInTheAncestor)
{
    const auto r = resolve(0x29, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}, {kSignaturePin, kTransport}, {kUnblockingCode, kNormal}}));
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, IdentifierNobodyGrantsAndNothingDefinesIsUnresolved)
{
    expectUnresolved(resolve(0x13, kMf, card()));
    expectUnresolved(resolve(0x13, kSignatureDf, card()));
}

TEST(SdoCondition, DefinitionOfAnotherOperationIsUnresolved)
{
    for (const std::uint8_t operation : {0xF3, 0x59, 0xA6}) {
        SCOPED_TRACE(operation);
        Card k = card();
        k.authStates = {authState(kSignatureDf, 0x30, operation, {userReference(0x22)})};
        expectUnresolved(resolve(0x30, kSignatureDf, k));
    }
}

TEST(SdoCondition, DefinitionWithAPreconditionIsUnresolved)
{
    const std::vector<Bytes> rules = {
        {0xFF, 0x22, 0xFF, 0x00, 0xFF}, // index 1: required first
        {0xFF, 0x00, 0xFF, 0x22, 0xFF}, // index 3: required first
        {0xFF, 0x00, 0x22, 0x00, 0xFF}, // index 2: must be absent
        {0xFF, 0x00, 0xFF, 0x00, 0x22}, // index 4: must be absent
        {0xFF, 0x00, 0x00, 0x00, 0xFF}, // index 2 is not "nothing" when it reads 00
        {0xFF, 0x00, 0xFF},             // index 3 missing: not shown to be empty
        {0xFF},
        {},
    };
    for (const auto& rule : rules) {
        SCOPED_TRACE(::testing::PrintToString(rule));
        Card k = card();
        k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {userReference(0x22)}, rule)};
        expectUnresolved(resolve(0x30, kSignatureDf, k));
    }
}

TEST(SdoCondition, DefinitionWithoutPreconditionsMayOmitTheLastOne)
{
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {userReference(0x22)}, {0xFF, 0x00, 0xFF, 0x00})};
    const auto r = resolve(0x30, kSignatureDf, k);
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}}));
}

TEST(SdoCondition, KeyReferenceIsAnotherAuthenticationAndNamesNoPin)
{
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {Crt{0xB8, 0x08, 0x00, 0x22}})};
    const auto r = resolve(0x30, kSignatureDf, k);
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_TRUE(r.pins.empty());
    EXPECT_TRUE(r.otherAuthentication);
}

TEST(SdoCondition, EveryKeyReferenceIsAnotherAuthentication)
{
    const std::vector<Crt> others = {
        {0xB8, 0x08, 0x00, 0x22}, {0xB4, 0x08, 0x00, 0x22}, {0xA6, 0x08, 0x00, 0x22},
        {0xA4, 0x80, 0x00, 0x22}, {0xA4, 0x70, 0x00, 0x22}, {0xA4, 0x40, 0x00, 0x22},
    };
    for (const auto& crt : others) {
        SCOPED_TRACE(::testing::PrintToString(crt));
        Card k = card();
        k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {crt})};
        const auto r = resolve(0x30, kSignatureDf, k);
        EXPECT_EQ(r.kind, ConditionKind::Resolved);
        EXPECT_TRUE(r.pins.empty());
        EXPECT_TRUE(r.otherAuthentication);
    }
}

TEST(SdoCondition, ReferenceOfAnUnknownShapeIsUnresolved)
{
    const std::vector<Crt> unknown = {
        {0xA4, 0x08, 0x01, 0x22}, // a user reference with another algorithm byte
        {0x99, 0x08, 0x00, 0x22}, // no reference tag
        {0xA4, 0x0C, 0x00, 0x22}, // a qualifier that is neither a user's nor a key's
        {0xA4, 0x00, 0x00, 0x22},
    };
    for (const auto& crt : unknown) {
        SCOPED_TRACE(::testing::PrintToString(crt));
        Card k = card();
        k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {crt})};
        expectUnresolved(resolve(0x30, kSignatureDf, k));

        // Not even beside a PIN and a key reference that are understood.
        k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {userReference(0x22), Crt{0xB8, 0x08, 0x00, 0x01}, crt})};
        expectUnresolved(resolve(0x30, kSignatureDf, k));
    }
}

TEST(SdoCondition, PinAndKeyReferenceTogetherGiveBoth)
{
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {userReference(0x03), Crt{0xB8, 0x08, 0x00, 0x01}})};
    const auto r = resolve(0x30, kSignatureDf, k);
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kUnblockingCode, kNormal}}));
    EXPECT_TRUE(r.otherAuthentication);
}

TEST(SdoCondition, BothUserAuthenticationQualifiersAreRead)
{
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {Crt{0xA4, 0x04, 0x00, 0x22}})};
    const auto r = resolve(0x30, kSignatureDf, k);
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}}));
    EXPECT_FALSE(r.otherAuthentication);
}

TEST(SdoCondition, CurrentDfBitAdmitsOnlyAPinInTheObjectsDf)
{
    // The PIN lives where the object does: the bit changes nothing.
    const auto own = resolve(0xA2, kSignatureDf, card());
    EXPECT_EQ(own.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(own), (Grants{{kSignaturePin, kNormal}}));

    // The unblocking code lives in the ancestor: without the bit it counts, with it it does not.
    const auto inherited = resolve(0x03, kSignatureDf, card());
    EXPECT_EQ(inherited.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(inherited), (Grants{{kUnblockingCode, kNormal}}));
    expectUnresolved(resolve(0x83, kSignatureDf, card()));
}

TEST(SdoCondition, CurrentDfBitReachesThePinsADefinitionNames)
{
    const auto r = resolve(0xA9, kSignatureDf, card());
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}, {kSignaturePin, kTransport}}));
}

TEST(SdoCondition, PinOutsideTheObjectsDfAndItsAncestorsDoesNotCount)
{
    // A sibling DF.
    Card sibling = card();
    sibling.pins[kSignaturePin].df = kOtherDf;
    expectUnresolved(resolve(0x22, kSignatureDf, sibling));

    // A descendant: the object lives in the MF, the PIN below it.
    expectUnresolved(resolve(0x22, kMf, card()));

    // A DF whose path only starts with the same bytes is not an ancestor.
    Card lookalike = card();
    lookalike.pins[kSignaturePin].df = {0x0D};
    expectUnresolved(resolve(0x22, kSignatureDf, lookalike));

    // A deeper object still inherits from every DF above it.
    const Bytes deep = {0x0D, 0xF5, 0x12, 0x34};
    const auto r = resolve(0x22, deep, card());
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}}));
}

TEST(SdoCondition, DefinitionInAnotherDfIsNotTheObjects)
{
    // One foreign definition at a time: two would be refused for being two.
    for (const auto& df : {kMf, kOtherDf, Bytes{0x0D, 0xF5, 0x12, 0x34}}) {
        SCOPED_TRACE(::testing::PrintToString(df));
        Card k = card();
        k.authStates = {authState(df, 0x29, 0x0C, {userReference(0x22), userReference(0x03)})};
        expectUnresolved(resolve(0x29, kSignatureDf, k));
    }
}

TEST(SdoCondition, ReferenceToAnotherDefinitionIsNotFollowed)
{
    // 30 := any of (2C); 2C := any of (22). Nobody grants 2C directly here, so 30 names no one.
    Card k = card();
    k.pins[kSignaturePin].usage->transportAuthId.reset();
    k.authStates = {anyOf(0x30, {0x2C}), anyOf(0x2C, {0x22})};
    expectUnresolved(resolve(0x30, kSignatureDf, k));

    // The definition one level down still resolves when asked for itself.
    const auto direct = resolve(0x2C, kSignatureDf, k);
    EXPECT_EQ(direct.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(direct), (Grants{{kSignaturePin, kNormal}}));
}

TEST(SdoCondition, PinWhoseUsageWasNotReadClaimsNoTransportMode)
{
    Card k = card();
    k.pins[kSignaturePin].usage.reset();

    const auto change = resolve(0x2C, kSignatureDf, k);
    EXPECT_EQ(change.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(change), (Grants{{kSignaturePin, kNormal}}));

    const auto unblock = resolve(0x29, kSignatureDf, k);
    EXPECT_EQ(unblock.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(unblock), (Grants{{kSignaturePin, kNormal}, {kUnblockingCode, kNormal}}));

    // With no definition either, the transport identifier is nobody's.
    k.authStates.clear();
    expectUnresolved(resolve(0x2C, kSignatureDf, k));
}

TEST(SdoCondition, DefinitionThatNamesNothingIsUnresolved)
{
    // "Any of nothing" is not a grant, and "none of nothing" is not "always".
    for (const std::uint8_t operation : {0x0C, 0xF3}) {
        SCOPED_TRACE(operation);
        Card k = card();
        k.authStates = {authState(kSignatureDf, 0x30, operation, {})};
        expectUnresolved(resolve(0x30, kSignatureDf, k));
    }
}

TEST(SdoCondition, KeyReferenceBesideAnUnreadUserReferenceIsUnresolved)
{
    // 55 may be a PIN that was not read; "only a non-PIN authentication" would then be false.
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x30, 0x0C, {Crt{0xB8, 0x08, 0x00, 0x01}, userReference(0x55)})};
    expectUnresolved(resolve(0x30, kSignatureDf, k));
}

TEST(SdoCondition, KeyReferenceBesideAnUnreadUserReferenceIsUnresolvedEvenWithAPin)
{
    // The PIN is granted, but what else satisfies the condition is a key and somebody who was not read.
    Card k = card();
    k.authStates = {
        authState(kSignatureDf, 0x30, 0x0C, {userReference(0x22), Crt{0xB8, 0x08, 0x00, 0x01}, userReference(0x55)})};
    expectUnresolved(resolve(0x30, kSignatureDf, k));
}

TEST(SdoCondition, UnreadUserReferenceBesideAPinIsReported)
{
    // 43 and 2A belong to nobody that was read; the unblocking code is still granted, and the gap is said.
    Card k = card();
    k.authStates = {anyOf(0x28, {0x43, 0x03, 0x2A})};
    const auto partial = resolve(0x28, kSignatureDf, k);
    EXPECT_EQ(partial.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(partial), (Grants{{kUnblockingCode, kNormal}}));
    EXPECT_FALSE(partial.otherAuthentication);
    EXPECT_TRUE(partial.unreadReference);

    // Every reference read: nothing is missing, through a definition or without one.
    EXPECT_FALSE(resolve(0x29, kSignatureDf, card()).unreadReference);
    EXPECT_FALSE(resolve(0x22, kSignatureDf, card()).unreadReference);
}

TEST(SdoCondition, UnreadableDefinitionOutweighsADirectGrant)
{
    // The PIN grants 2C in transport mode, but the object defining 2C is not one this reading understands.
    Card k = card();
    k.authStates = {authState(kSignatureDf, 0x2C, 0xF3, {userReference(0x22)})};
    expectUnresolved(resolve(0x2C, kSignatureDf, k));
}

TEST(SdoCondition, TwoDefinitionsOfOneIdentifierAreUnresolved)
{
    Card k = card();
    k.authStates = {anyOf(0x30, {0x22}), anyOf(0x30, {0x03})};
    expectUnresolved(resolve(0x30, kSignatureDf, k));
}

TEST(SdoCondition, PinReachedTwiceIsListedOnce)
{
    // Directly and through a definition of the same identifier, and by two references of one definition.
    Card k = card();
    k.authStates = {anyOf(0x22, {0x22}), anyOf(0x30, {0x22, 0x22})};
    for (const std::uint8_t c : {0x22, 0x30}) {
        SCOPED_TRACE(c);
        const auto r = resolve(c, kSignatureDf, k);
        EXPECT_EQ(r.kind, ConditionKind::Resolved);
        ASSERT_EQ(r.pins.size(), 1u);
        EXPECT_EQ(r.pins[0].pin, kSignaturePin);
        EXPECT_FALSE(r.pins[0].transportMode);
    }
}

TEST(SdoCondition, ObjectsOfAnotherTypeAreNotReadAsPinsOrDefinitions)
{
    Card k = card();
    k.pins[kSignaturePin].type = 0x105B;
    expectUnresolved(resolve(0x22, kSignatureDf, k));

    Card d = card();
    d.pins[kSignaturePin].usage.reset();
    d.authStates = {anyOf(0x2C, {0x22})};
    d.authStates[0].type = 0x1041;
    expectUnresolved(resolve(0x2C, kSignatureDf, d));
}

TEST(SdoCondition, NothingReadResolvesOnlyTheTwoConstants)
{
    EXPECT_EQ(resolveCondition(0x00, kMf, {}, {}).kind, ConditionKind::Always);
    EXPECT_EQ(resolveCondition(0xFF, kMf, {}, {}).kind, ConditionKind::Never);
    expectUnresolved(resolveCondition(0x22, kMf, {}, {}));
}

// ---------------------------------------------------------------------------
// The answer to a GET DATA for an object's control parameters, and the type of a key object
// ---------------------------------------------------------------------------

namespace {

/// 70 { BF 80 46 { 62 { 82 10 <typeLow>, 83 00 46, 8A <lifeCycle> } } }: the control parameters of key object 46.
Bytes wellFormedKeyControl(std::uint8_t typeLow, std::uint8_t lifeCycle)
{
    const Bytes fields = {0x82, 0x02, 0x10, typeLow, 0x83, 0x02, 0x00, 0x46, 0x8A, 0x01, lifeCycle};
    Bytes bytes = {0x70, 0x11, 0xBF, 0x80, 0x46, 0x0D, 0x62, 0x0B};
    bytes.insert(bytes.end(), fields.begin(), fields.end());
    return bytes;
}

/// The same with one byte after the object, which does not belong to it.
Bytes keyControlWithATrailingByte(std::uint8_t typeLow, std::uint8_t lifeCycle)
{
    auto bytes = wellFormedKeyControl(typeLow, lifeCycle);
    bytes.push_back(0x00);
    return bytes;
}

} // namespace

TEST(SdoAnswer, TheObjectOfTheNumberAskedIsRead)
{
    const auto answer = LibreSCRS::pkcs15::sdoAnswer(0x9000, wellFormedKeyControl(0x59, 0x04), 0x46);
    ASSERT_TRUE(answer.object.has_value());
    EXPECT_FALSE(answer.refused);
    EXPECT_EQ(answer.object->type, 0x1059);
    EXPECT_EQ(answer.object->lifeCycle, std::optional<std::uint8_t>{0x04});
    EXPECT_TRUE(answer.object->df.empty()); // the DF is the caller's
}

TEST(SdoAnswer, NoSuchObjectIsNotARefusal)
{
    const auto answer = LibreSCRS::pkcs15::sdoAnswer(0x6A88, {}, 0x46);
    EXPECT_FALSE(answer.object.has_value());
    EXPECT_FALSE(answer.refused);
}

TEST(SdoAnswer, AnyOtherStatusIsARefusal)
{
    for (const std::uint16_t sw : {0x6982, 0x6985, 0x6A82, 0x6D00, 0x6F00, 0x6100, 0x6283}) {
        SCOPED_TRACE(sw);
        // Bytes beside a status other than 9000 are not read, also when they would be the object.
        const auto answer = LibreSCRS::pkcs15::sdoAnswer(sw, wellFormedKeyControl(0x59, 0x04), 0x46);
        EXPECT_FALSE(answer.object.has_value());
        EXPECT_TRUE(answer.refused);
    }
}

TEST(SdoAnswer, BytesThatAreNotTheObjectOfThatNumberAreARefusal)
{
    for (const Bytes& bytes : {Bytes{}, keyControlWithATrailingByte(0x59, 0x04), Bytes{0x70, 0x00}}) {
        const auto answer = LibreSCRS::pkcs15::sdoAnswer(0x9000, bytes, 0x46);
        EXPECT_FALSE(answer.object.has_value());
        EXPECT_TRUE(answer.refused);
    }
    // The object of another number.
    const auto other = LibreSCRS::pkcs15::sdoAnswer(0x9000, wellFormedKeyControl(0x59, 0x04), 0x47);
    EXPECT_FALSE(other.object.has_value());
    EXPECT_TRUE(other.refused);
}

TEST(SdoAnswer, KeyTypesArePrivateKeysAndKeyPairsOfEitherFamily)
{
    for (const std::uint16_t type : {0x1051, 0x1053, 0x1059, 0x105B})
        EXPECT_TRUE(LibreSCRS::pkcs15::isSdoKeyType(type)) << type;
    for (const std::uint16_t type : {0x0000, 0x1041, 0x1043, 0x1050, 0x1052, 0x105A, 0x105C, 0x2051})
        EXPECT_FALSE(LibreSCRS::pkcs15::isSdoKeyType(type)) << type;
    static_assert(LibreSCRS::pkcs15::isSdoKeyType(0x1051));
}

// ---------------------------------------------------------------------------
// The questions the conditions bring, and a condition read with what the search came to
// ---------------------------------------------------------------------------

namespace {

using LibreSCRS::pkcs15::AuthStateQuestion;
using LibreSCRS::pkcs15::resolveFromSearch;
using Outcome = ::pkcs15::SdoSearchOutcome;

Outcome outcome(Outcome::Kind kind, std::optional<SdoObject> object = std::nullopt)
{
    return Outcome{.kind = kind, .object = std::move(object)};
}

void expectSame(const ResolvedCondition& a, const ResolvedCondition& b)
{
    EXPECT_EQ(a.kind, b.kind);
    EXPECT_EQ(grants(a), grants(b));
    EXPECT_EQ(a.otherAuthentication, b.otherAuthentication);
    EXPECT_EQ(a.unreadReference, b.unreadReference);
}

} // namespace

TEST(SdoQuestions, EachPinReadWholeAsksForItsChangeAndUnblockConditionsAndEachKeyForItsActivation)
{
    SdoObject user = pin(kMf, 0x06);
    user.acl = {0x00, 0x13, 0x13, 0x00, 0x0C};
    SdoObject signature = pin(kSignatureDf, 0x22, 0x2C);
    signature.acl = {0x00, 0xA9, 0xFF};
    SdoObject controlOnly = pin(kMf, 0x03);
    controlOnly.usage.reset();
    controlOnly.acl = {0x00, 0x05, 0x05};
    SdoObject key;
    key.df = kSignatureDf;
    key.type = 0x105B;
    key.acl = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22};
    SdoObject shortKey = key;
    shortKey.acl.resize(11);

    const std::vector<const SdoObject*> pins = {&user, &controlOnly, &signature};
    const std::vector<const SdoObject*> keys = {&shortKey, &key};
    const auto questions = LibreSCRS::pkcs15::authStateQuestions(pins, keys);
    // In order, the same question as often as a condition names it; bit 7 is not part of the identifier; always,
    // never and a rule too short ask nothing; a PIN read without its usage part brings no question.
    EXPECT_EQ(questions,
              (std::vector<AuthStateQuestion>{{kMf, 0x13}, {kMf, 0x13}, {kSignatureDf, 0x29}, {kSignatureDf, 0x22}}));
}

TEST(SdoQuestions, OnlyIdentifiersAreNamed)
{
    for (const std::uint8_t c : {0x00, 0x80, 0xFF, 0x7D, 0x7E, 0x7F, 0xFD})
        EXPECT_FALSE(LibreSCRS::pkcs15::namesIdentifier(c)) << int{c};
    for (const std::uint8_t c : {0x01, 0x13, 0x7C, 0x81, 0xA9, 0xFC})
        EXPECT_TRUE(LibreSCRS::pkcs15::namesIdentifier(c)) << int{c};
}

TEST(SdoQuestions, AnAuthStateObjectDefinesItsOwnIdentifierOnly)
{
    const auto state = anyOf(0x2C, {0x22});
    EXPECT_TRUE(LibreSCRS::pkcs15::definesAuthState(state, 0x2C));
    EXPECT_FALSE(LibreSCRS::pkcs15::definesAuthState(state, 0x29));
    EXPECT_FALSE(LibreSCRS::pkcs15::definesAuthState(pin(kSignatureDf, 0x2C), 0x2C));
}

TEST(SdoFromSearch, AConditionThatNamesNoIdentifierNeedsNoSearch)
{
    const Card k = card();
    EXPECT_EQ(resolveFromSearch(0x00, kSignatureDf, k.pins, nullptr).kind, ConditionKind::Always);
    EXPECT_EQ(resolveFromSearch(0xFF, kSignatureDf, k.pins, nullptr).kind, ConditionKind::Never);
    const auto unresolved = outcome(Outcome::Kind::Unresolved);
    EXPECT_EQ(resolveFromSearch(0x00, kSignatureDf, k.pins, &unresolved).kind, ConditionKind::Always);
}

TEST(SdoFromSearch, FoundAndAbsentResolveAsTheyDid)
{
    const Card k = card();
    const auto found = outcome(Outcome::Kind::Found, k.authStates[0]);
    expectSame(resolveFromSearch(0x2C, kSignatureDf, k.pins, &found),
               resolveCondition(0x2C, kSignatureDf, k.pins, std::span{&k.authStates[0], 1}));
    EXPECT_EQ(resolveFromSearch(0x2C, kSignatureDf, k.pins, &found).kind, ConditionKind::Resolved);

    const auto absent = outcome(Outcome::Kind::Absent);
    for (const std::uint8_t c : {0x22, 0x2C, 0x30}) {
        SCOPED_TRACE(int{c});
        expectSame(resolveFromSearch(c, kSignatureDf, k.pins, &absent), resolveCondition(c, kSignatureDf, k.pins, {}));
    }
    EXPECT_FALSE(resolveFromSearch(0x22, kSignatureDf, k.pins, &absent).unreadReference);
}

TEST(SdoFromSearch, ASearchThatSaysNothingLeavesTheConditionUnresolved)
{
    const Card k = card();
    const auto unresolved = outcome(Outcome::Kind::Unresolved);
    const auto foundWithoutObject = outcome(Outcome::Kind::Found);
    expectUnresolved(resolveFromSearch(0x22, kSignatureDf, k.pins, nullptr));
    expectUnresolved(resolveFromSearch(0x22, kSignatureDf, k.pins, &unresolved));
    expectUnresolved(resolveFromSearch(0x22, kSignatureDf, k.pins, &foundWithoutObject));
}

// Only the own number was asked: a direct grant still resolves, and says that other authentications may satisfy
// the condition too.
TEST(SdoFromSearch, OnlyTheOwnNumberAskedResolvesWithAnUnreadReference)
{
    const Card k = card();
    const auto ownNumberOnly = outcome(Outcome::Kind::OwnNumberOnly);
    const auto r = resolveFromSearch(0x22, kSignatureDf, k.pins, &ownNumberOnly);
    EXPECT_EQ(r.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(r), (Grants{{kSignaturePin, kNormal}}));
    EXPECT_FALSE(r.otherAuthentication);
    EXPECT_TRUE(r.unreadReference);
    // The transport identifier of the signature PIN, granted directly in transport mode.
    const auto transport = resolveFromSearch(0x2C, kSignatureDf, k.pins, &ownNumberOnly);
    EXPECT_EQ(transport.kind, ConditionKind::Resolved);
    EXPECT_EQ(grants(transport), (Grants{{kSignaturePin, kTransport}}));
    EXPECT_TRUE(transport.unreadReference);
    // Nobody read grants it: unresolved as without any object, with no flag.
    expectUnresolved(resolveFromSearch(0x30, kSignatureDf, k.pins, &ownNumberOnly));
}

// The definition was not seen, for whatever reason, and nobody read grants the identifier: the card did not say
// who satisfies the condition.
TEST(SdoFromSearch, AnIdentifierWhoseDefinitionWasNotSeenIsUndefined)
{
    const Card k = card();
    for (const auto kind : {Outcome::Kind::Absent, Outcome::Kind::OwnNumberOnly, Outcome::Kind::Unresolved}) {
        SCOPED_TRACE(static_cast<int>(kind));
        const auto o = outcome(kind);
        const auto r = resolveFromSearch(0x30, kSignatureDf, k.pins, &o);
        EXPECT_EQ(r.kind, ConditionKind::Unresolved);
        EXPECT_TRUE(r.undefinedIdentifier);
        EXPECT_TRUE(r.pins.empty());
        EXPECT_FALSE(resolveFromSearch(0x22, kSignatureDf, k.pins, &o).undefinedIdentifier) << "a PIN grants it";
        EXPECT_FALSE(resolveFromSearch(0x7E, kSignatureDf, k.pins, &o).undefinedIdentifier) << "no identifier";
        EXPECT_FALSE(resolveFromSearch(0xFF, kSignatureDf, k.pins, &o).undefinedIdentifier);
    }
}

TEST(SdoFromSearch, ADefinitionThatWasSeenOrNoOutcomeIsNotUndefined)
{
    const Card k = card();
    EXPECT_FALSE(resolveFromSearch(0x30, kSignatureDf, k.pins, nullptr).undefinedIdentifier);
    auto notUnderstood = anyOf(0x30, {0x03});
    notUnderstood.operation = 0x0D;
    const auto found = outcome(Outcome::Kind::Found, notUnderstood);
    const auto r = resolveFromSearch(0x30, kSignatureDf, k.pins, &found);
    EXPECT_EQ(r.kind, ConditionKind::Unresolved);
    EXPECT_FALSE(r.undefinedIdentifier);
    const auto foundWithoutObject = outcome(Outcome::Kind::Found);
    EXPECT_FALSE(resolveFromSearch(0x30, kSignatureDf, k.pins, &foundWithoutObject).undefinedIdentifier);
}

TEST(SdoConditionScope, AConditionReachesItsOwnDfAndWithoutBit7TheOnesAbove)
{
    using LibreSCRS::pkcs15::conditionReaches;
    const std::vector<std::uint8_t> otherDf = {0x50, 0x15};
    EXPECT_TRUE(conditionReaches(0x29, kSignatureDf, kSignatureDf));
    EXPECT_TRUE(conditionReaches(0xA9, kSignatureDf, kSignatureDf));
    EXPECT_TRUE(conditionReaches(0x29, kSignatureDf, kMf));
    EXPECT_FALSE(conditionReaches(0xA9, kSignatureDf, kMf));
    EXPECT_FALSE(conditionReaches(0x29, kSignatureDf, otherDf));
    EXPECT_FALSE(conditionReaches(0x13, kMf, kSignatureDf)) << "a DF below is not above";
}
