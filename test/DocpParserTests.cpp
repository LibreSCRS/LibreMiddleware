// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "docp_parser.h"
#include "fixtures/appletsuitegen1_docp_20260721.h"
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <vector>

using LibreSCRS::pkcs15::parseDocpCounters;
using namespace LibreSCRS::test::fixtures;

TEST(DocpParser, PukCarriesTriesUsesAndResets)
{
    const auto c = parseDocpCounters(kAppletSuiteGen1PukDocp);
    EXPECT_EQ(c.retriesMax, 5);
    EXPECT_EQ(c.retriesLeft, 5);
    EXPECT_EQ(c.usesMax, 20);
    EXPECT_EQ(c.usesLeft, 16);
    EXPECT_EQ(c.unblocksLeft, 5);
}

TEST(DocpParser, UserPinCarriesOnlyTries)
{
    const auto c = parseDocpCounters(kAppletSuiteGen1UserPinDocp);
    EXPECT_EQ(c.retriesMax, 3);
    EXPECT_EQ(c.retriesLeft, 3);
    EXPECT_FALSE(c.usesMax.has_value());
    EXPECT_FALSE(c.usesLeft.has_value());
    EXPECT_FALSE(c.unblocksLeft.has_value());
}

TEST(DocpParser, EmptyOrTruncatedYieldsNothing)
{
    EXPECT_FALSE(parseDocpCounters({}).retriesMax.has_value());
    // A 62 template header with no content.
    const std::array<std::uint8_t, 4> stub = {0x70, 0x02, 0x62, 0x00};
    const auto c = parseDocpCounters(stub);
    EXPECT_FALSE(c.retriesMax.has_value());
    EXPECT_FALSE(c.usesMax.has_value());
}

TEST(DocpParser, IgnoresCounterByteValuesInsideAccessRules)
{
    // The 86/87 access-rule values contain 0x05/0xFF bytes; the walker
    // must not read them as counter tags. PUK fixture exercises this
    // (86 value has 0x05); assert the parse still equals the true tags.
    const auto c = parseDocpCounters(kAppletSuiteGen1PukDocp);
    EXPECT_EQ(c.usesMax, 20); // not a stray 0x05 from an 86 value
}

// --- The strict reading: an object is either the one asked for, whole, or not read ---

using LibreSCRS::pkcs15::parseSdoControl;
using LibreSCRS::pkcs15::parseSdoPinUsage;

namespace {

using Bytes = std::vector<std::uint8_t>;

// One field with a short-form length, which is all an object answer needs.
Bytes field(std::initializer_list<std::uint8_t> tag, const Bytes& value)
{
    EXPECT_LT(value.size(), 0x80u) << "the helper writes short-form lengths only";
    Bytes out(tag);
    out.push_back(static_cast<std::uint8_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

Bytes operator+(Bytes left, const Bytes& right)
{
    left.insert(left.end(), right.begin(), right.end());
    return left;
}

// 70 L BF 80 <orf> L <template> L <content>
Bytes objectAnswer(std::uint8_t orf, std::initializer_list<std::uint8_t> templateTag, const Bytes& content)
{
    return field({0x70}, field({0xBF, 0x80, orf}, field(templateTag, content)));
}

Bytes controlAnswer(std::uint8_t orf, const Bytes& content)
{
    return objectAnswer(orf, {0x62}, content);
}

Bytes usageAnswer(std::uint8_t orf, const Bytes& content)
{
    return objectAnswer(orf, {0x7F, 0x41}, content);
}

// A signature PIN in its own DF: activated, three tries of three, twenty
// unblocks, and an access rule that names other objects' identifiers.
Bytes signaturePinControl()
{
    return field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x00, 0x12}) +
           field({0x86}, {0x00, 0x2C, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}) +
           field({0x87}, {0x10, 0x2C, 0x29, 0x10, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}) +
           field({0x8A}, {0x05}) + field({0x99}, {0x14}) + field({0x9A}, {0x03}) + field({0x9B}, {0x03});
}

// An unblocking code good for thirty uses, with no life-cycle field at all.
Bytes unblockingCodeControl()
{
    return field({0x82}, {0x10, 0x41, 0x03}) + field({0x83}, {0x00, 0x13}) +
           field({0x86}, {0x00, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}) +
           field({0x99}, {0x05}) + field({0x9A}, {0x05}) + field({0x9B}, {0x05}) + field({0x9C}, {0x00, 0x1E}) +
           field({0x9D}, {0x00, 0x1E});
}

// A deactivated signature key pair: no counters, a field the parser does not
// know (9E) after the life cycle.
Bytes signatureKeyControl()
{
    return field({0x82}, {0x10, 0x5B}) + field({0x83}, {0x00, 0x46}) +
           field({0x86}, {0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x22, 0xFF, 0xFF, 0x22}) +
           field({0x8A}, {0x04}) + field({0x9E}, {0x01});
}

// The two answers below are derived as makeGen1DocpOtherObject and
// makeGen1DocpOverrun derive theirs in Pkcs15ExistingRowsTests.cpp, whose
// builders are local to that file.

// The captured unblocking-code answer with its identifier field naming
// another object (83: 00 13 -> 00 14).
Bytes capturedAnswerNamingAnotherObject()
{
    Bytes object(kAppletSuiteGen1PukDocp.begin(), kAppletSuiteGen1PukDocp.end());
    const std::array<std::uint8_t, 4> identifier{0x83, 0x02, 0x00, 0x13};
    const auto at = std::search(object.begin(), object.end(), identifier.begin(), identifier.end());
    EXPECT_NE(at, object.end()) << "the captured object no longer carries the identifier field";
    if (at != object.end())
        *(at + 3) = 0x14;
    return object;
}

// The captured unblocking-code answer up to and including its tries left
// (9B), then a usage field (9C) whose length runs past the end of the
// template. The lengths around it are those of what is really there.
Bytes capturedAnswerOverrunningItsTemplate()
{
    const auto& captured = kAppletSuiteGen1PukDocp;
    const std::array<std::uint8_t, 3> triesLeft{0x9B, 0x01, 0x05};
    const auto at = std::search(captured.begin(), captured.end(), triesLeft.begin(), triesLeft.end());
    EXPECT_NE(at, captured.end()) << "the captured object no longer carries its tries left";
    // 70 LL BF 80 13 LL 62 LL: the template's content starts at offset 8.
    Bytes content(captured.begin() + 8, at == captured.end() ? captured.end() : at + 3);
    content.insert(content.end(), {0x9C, 0x05, 0x00, 0x14}); // five bytes announced, two present
    return controlAnswer(0x13, content);
}

} // namespace

TEST(SdoControl, SignaturePinCarriesIdentityRuleLifeCycleAndCounters)
{
    const auto object = parseSdoControl(controlAnswer(0x12, signaturePinControl()), 0x12);
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1041);
    EXPECT_EQ(object->authId, 0x22);
    EXPECT_EQ(object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x12}));
    EXPECT_EQ(object->acl, (Bytes{0x00, 0x2C, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}));
    EXPECT_EQ(object->lifeCycle, 0x05);
    EXPECT_EQ(object->counters.retriesMax, 3);
    EXPECT_EQ(object->counters.retriesLeft, 3);
    EXPECT_EQ(object->counters.unblocksLeft, 20);
    EXPECT_FALSE(object->counters.usesMax.has_value());
    EXPECT_FALSE(object->counters.usesLeft.has_value());
    EXPECT_EQ(object->operation, 0);
    EXPECT_TRUE(object->crts.empty());
    // Where the object was read is the reader's knowledge, and the usage part
    // is another answer: the parser fills neither.
    EXPECT_TRUE(object->df.empty());
    EXPECT_FALSE(object->usage.has_value());
}

TEST(SdoControl, UnblockingCodeCarriesItsUsesAndNoLifeCycle)
{
    const auto object = parseSdoControl(controlAnswer(0x13, unblockingCodeControl()), 0x13);
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1041);
    EXPECT_EQ(object->authId, 0x03);
    EXPECT_EQ(object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x13}));
    EXPECT_FALSE(object->lifeCycle.has_value());
    EXPECT_EQ(object->counters.retriesMax, 5);
    EXPECT_EQ(object->counters.retriesLeft, 5);
    EXPECT_EQ(object->counters.usesMax, 30);
    EXPECT_EQ(object->counters.usesLeft, 30);
    EXPECT_EQ(object->counters.unblocksLeft, 5);
}

TEST(SdoControl, KeyCarriesTypeIdentityRuleAndLifeCycle)
{
    // The reference is above 31: the tag carries it whole.
    const auto object = parseSdoControl(controlAnswer(0x46, signatureKeyControl()), 0x46);
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x105B);
    EXPECT_FALSE(object->authId.has_value());
    EXPECT_EQ(object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x46}));
    EXPECT_EQ(object->acl, (Bytes{0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x22, 0xFF, 0xFF, 0x22}));
    EXPECT_EQ(object->lifeCycle, 0x04);
    EXPECT_FALSE(object->counters.retriesMax.has_value());
    EXPECT_FALSE(object->counters.retriesLeft.has_value());
    EXPECT_FALSE(object->counters.unblocksLeft.has_value());
}

TEST(SdoControl, AuthenticationStateCarriesWhatItDefinesAndFromWhat)
{
    const Bytes content = field({0x82}, {0x10, 0x43, 0x2C, 0x0C, 0xA4, 0x08, 0x00, 0x22}) +
                          field({0x83}, {0x00, 0x01}) + field({0x86}, {0xFF, 0x00, 0xFF, 0x00, 0xFF});
    const auto object = parseSdoControl(controlAnswer(0x01, content), 0x01);
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1043);
    EXPECT_EQ(object->authId, 0x2C);
    EXPECT_EQ(object->operation, 0x0C);
    EXPECT_EQ(object->crts, (std::vector<std::array<std::uint8_t, 4>>{{0xA4, 0x08, 0x00, 0x22}}));
    EXPECT_EQ(object->acl, (Bytes{0xFF, 0x00, 0xFF, 0x00, 0xFF}));
}

TEST(SdoControl, AuthenticationStateKeepsEveryReferenceInOrder)
{
    const Bytes content = field({0x82}, {0x10, 0x43, 0x29, 0x0C, 0xA4, 0x08, 0x00, 0x22, 0xA4, 0x08, 0x00, 0x03, 0xA4,
                                         0x08, 0x00, 0x2C}) +
                          field({0x83}, {0x00, 0x29}) + field({0x86}, {0xFF, 0x00, 0xFF, 0x00, 0xFF});
    const auto object = parseSdoControl(controlAnswer(0x29, content), 0x29);
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->authId, 0x29);
    EXPECT_EQ(object->crts, (std::vector<std::array<std::uint8_t, 4>>{
                                {0xA4, 0x08, 0x00, 0x22}, {0xA4, 0x08, 0x00, 0x03}, {0xA4, 0x08, 0x00, 0x2C}}));
}

TEST(SdoControl, CapturedUnblockingCodeGivesTheLenientParsersNumbers)
{
    const auto lenient = parseDocpCounters(kAppletSuiteGen1PukDocp);
    const auto strict = parseSdoControl(kAppletSuiteGen1PukDocp, 0x13);
    ASSERT_TRUE(strict.has_value());
    EXPECT_EQ(strict->counters.retriesMax, lenient.retriesMax);
    EXPECT_EQ(strict->counters.retriesLeft, lenient.retriesLeft);
    EXPECT_EQ(strict->counters.usesMax, lenient.usesMax);
    EXPECT_EQ(strict->counters.usesLeft, lenient.usesLeft);
    EXPECT_EQ(strict->counters.unblocksLeft, lenient.unblocksLeft);
    // Not two absences agreeing with each other.
    EXPECT_EQ(strict->counters.retriesLeft, 5);
    EXPECT_EQ(strict->counters.usesLeft, 16);
    EXPECT_EQ(strict->type, 0x1041);
    EXPECT_EQ(strict->authId, 0x03);
    EXPECT_EQ(strict->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x13}));
}

TEST(SdoControl, CapturedUserPinGivesTheLenientParsersNumbers)
{
    const auto lenient = parseDocpCounters(kAppletSuiteGen1UserPinDocp);
    const auto strict = parseSdoControl(kAppletSuiteGen1UserPinDocp, 0x06);
    ASSERT_TRUE(strict.has_value());
    EXPECT_EQ(strict->counters.retriesMax, lenient.retriesMax);
    EXPECT_EQ(strict->counters.retriesLeft, lenient.retriesLeft);
    EXPECT_EQ(strict->counters.usesMax, lenient.usesMax);
    EXPECT_EQ(strict->counters.usesLeft, lenient.usesLeft);
    EXPECT_EQ(strict->counters.unblocksLeft, lenient.unblocksLeft);
    EXPECT_EQ(strict->counters.retriesLeft, 3);
    EXPECT_EQ(strict->authId, 0x06);
    EXPECT_EQ(strict->acl, (Bytes{0x00, 0x13, 0x03, 0x00, 0x0C}));
    EXPECT_FALSE(strict->lifeCycle.has_value());
}

// Two parsers, two contracts, the same bytes: the lenient one returns what it
// finds, the strict one refuses whatever is not proven to be the object asked
// for.
TEST(SdoControl, AnswerNamingAnotherObjectIsReadLenientlyAndRefusedStrictly)
{
    const auto answer = capturedAnswerNamingAnotherObject();
    const auto lenient = parseDocpCounters(answer);
    EXPECT_EQ(lenient.retriesMax, 5);
    EXPECT_EQ(lenient.retriesLeft, 5);
    EXPECT_EQ(lenient.usesMax, 20);
    EXPECT_EQ(lenient.usesLeft, 16);
    EXPECT_EQ(lenient.unblocksLeft, 5);
    EXPECT_FALSE(parseSdoControl(answer, 0x13).has_value());
    // Nor is it the object its identifier names: the tag says otherwise.
    EXPECT_FALSE(parseSdoControl(answer, 0x14).has_value());
}

TEST(SdoControl, AnswerOverrunningItsTemplateIsReadLenientlyAndRefusedStrictly)
{
    const auto answer = capturedAnswerOverrunningItsTemplate();
    const auto lenient = parseDocpCounters(answer);
    EXPECT_EQ(lenient.retriesMax, 5);
    EXPECT_EQ(lenient.retriesLeft, 5);
    EXPECT_FALSE(lenient.usesMax.has_value());
    EXPECT_FALSE(lenient.usesLeft.has_value());
    EXPECT_EQ(lenient.unblocksLeft, 5);
    EXPECT_FALSE(parseSdoControl(answer, 0x13).has_value());
}

TEST(SdoControl, KeyAnsweredForAPinReferenceIsReadLenientlyAndRefusedStrictly)
{
    // A key reference cut to five bits (46 -> 06) is a PIN's reference. The
    // key's object under that reference -- in its own wrapper, and in the
    // wrapper of the reference asked for -- is not the object asked for.
    const auto content = signatureKeyControl();
    for (const auto& answer : {controlAnswer(0x46, content), controlAnswer(0x06, content)}) {
        const auto lenient = parseDocpCounters(answer);
        EXPECT_FALSE(lenient.retriesMax.has_value());
        EXPECT_FALSE(lenient.retriesLeft.has_value());
        EXPECT_FALSE(lenient.usesMax.has_value());
        EXPECT_FALSE(lenient.usesLeft.has_value());
        EXPECT_FALSE(lenient.unblocksLeft.has_value());
        EXPECT_FALSE(parseSdoControl(answer, 0x06).has_value());
    }
}

TEST(SdoControl, RefusesEmptyAndStubAnswers)
{
    EXPECT_FALSE(parseSdoControl({}, 0x12).has_value());
    const std::array<std::uint8_t, 4> stub = {0x70, 0x02, 0x62, 0x00};
    EXPECT_FALSE(parseSdoControl(stub, 0x12).has_value());
    // The whole wrapper around a template with nothing in it.
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, {}), 0x12).has_value());
}

TEST(SdoControl, RefusesAnIdentifierThatIsNotTheOneAskedFor)
{
    const Bytes content = field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x00, 0x19}) + field({0x9B}, {0x03});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, content), 0x12).has_value());
    // An identifier of the wrong size is not one either.
    const Bytes oneByte = field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x12}) + field({0x9B}, {0x03});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, oneByte), 0x12).has_value());
    // And an object that carries none is not proven to be anything.
    const Bytes none = field({0x82}, {0x10, 0x41, 0x22}) + field({0x9B}, {0x03});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, none), 0x12).has_value());
}

TEST(SdoControl, RefusesAWrapperForAnotherObject)
{
    // The content is the object asked for; the tag around it is not.
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x13, signaturePinControl()), 0x12).has_value());
    // The usage template is not the control template.
    EXPECT_FALSE(parseSdoControl(usageAnswer(0x12, signaturePinControl()), 0x12).has_value());
}

TEST(SdoControl, RefusesATruncatedAnswer)
{
    auto answer = controlAnswer(0x12, signaturePinControl());
    ASSERT_TRUE(parseSdoControl(answer, 0x12).has_value());
    // Every proper prefix: an outer length that runs past the end.
    for (std::size_t length = 0; length < answer.size(); ++length)
        EXPECT_FALSE(parseSdoControl(std::span(answer).first(length), 0x12).has_value()) << "prefix of " << length;
    // A last field cut short while every length around it is honest.
    auto content = signaturePinControl();
    content.pop_back();
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, content), 0x12).has_value());
    // Bytes after the object are not part of it.
    answer.push_back(0x00);
    EXPECT_FALSE(parseSdoControl(answer, 0x12).has_value());
}

TEST(SdoControl, RefusesATypeFieldTooShortToNameAType)
{
    const Bytes content = field({0x82}, {0x10}) + field({0x83}, {0x00, 0x12}) + field({0x9B}, {0x03});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, content), 0x12).has_value());
    const Bytes none = field({0x83}, {0x00, 0x12}) + field({0x9B}, {0x03});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, none), 0x12).has_value());
}

TEST(SdoControl, RefusesATypeFieldOfTheWrongShapeForItsType)
{
    // A PIN's is its type and the identifier it grants, nothing else.
    const Bytes pinWithout = field({0x82}, {0x10, 0x41}) + field({0x83}, {0x00, 0x12});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, pinWithout), 0x12).has_value());
    const Bytes pinWithMore = field({0x82}, {0x10, 0x41, 0x22, 0x00}) + field({0x83}, {0x00, 0x12});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, pinWithMore), 0x12).has_value());
    // An authentication state's references come four bytes at a time.
    const Bytes halfReference = field({0x82}, {0x10, 0x43, 0x2C, 0x0C, 0xA4, 0x08}) + field({0x83}, {0x00, 0x01});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x01, halfReference), 0x01).has_value());
    const Bytes noOperation = field({0x82}, {0x10, 0x43, 0x2C}) + field({0x83}, {0x00, 0x01});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x01, noOperation), 0x01).has_value());
}

TEST(SdoControl, RefusesACounterOfTheWrongLength)
{
    // Wrong length is malformed, not absent: nothing of the object is read.
    // The object around the bad field is read on its own and carries none of
    // the fields tried, so each refusal is for the length and nothing else.
    const Bytes base = field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x00, 0x12});
    ASSERT_TRUE(parseSdoControl(controlAnswer(0x12, base), 0x12).has_value());
    for (const Bytes& bad : {field({0x9B}, {0x00, 0x03}), field({0x99}, {0x00, 0x05}), field({0x9A}, {}),
                             field({0x9C}, {0x1E}), field({0x9D}, {0x00, 0x00, 0x1E}), field({0x8A}, {0x05, 0x05})}) {
        EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, base + bad), 0x12).has_value()) << "field " << int{bad[0]};
    }
    // The lenient parser, same bytes: the fields it understands, the rest skipped.
    const Bytes content = field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x00, 0x12}) + field({0x9A}, {0x03}) +
                          field({0x9B}, {0x00, 0x03});
    const auto lenient = parseDocpCounters(controlAnswer(0x12, content));
    EXPECT_EQ(lenient.retriesMax, 3);
    EXPECT_FALSE(lenient.retriesLeft.has_value());
}

TEST(SdoControl, RefusesAFieldGivenTwice)
{
    const Bytes content =
        field({0x82}, {0x10, 0x41, 0x22}) + field({0x83}, {0x00, 0x12}) + field({0x9B}, {0x03}) + field({0x9B}, {0x00});
    EXPECT_FALSE(parseSdoControl(controlAnswer(0x12, content), 0x12).has_value());
}

TEST(SdoPinUsage, CarriesTransportIdentifierAndLengths)
{
    const Bytes content = field({0x40}, {0x2C}) + field({0x80}, {0x06}) + field({0x81}, {0x06});
    const auto usage = parseSdoPinUsage(usageAnswer(0x12, content), 0x12);
    ASSERT_TRUE(usage.has_value());
    EXPECT_EQ(usage->transportAuthId, 0x2C);
    EXPECT_EQ(usage->maxLength, 6);
    EXPECT_EQ(usage->minLength, 6);
}

TEST(SdoPinUsage, MaximumAndMinimumAreNotSwapped)
{
    const Bytes content = field({0x40}, {0x00}) + field({0x80}, {0x0A}) + field({0x81}, {0x04});
    const auto usage = parseSdoPinUsage(usageAnswer(0x13, content), 0x13);
    ASSERT_TRUE(usage.has_value());
    EXPECT_EQ(usage->maxLength, 10);
    EXPECT_EQ(usage->minLength, 4);
}

TEST(SdoPinUsage, ZeroTransportIdentifierMeansNotInTransport)
{
    const Bytes content = field({0x40}, {0x00}) + field({0x80}, {0x06}) + field({0x81}, {0x06});
    const auto usage = parseSdoPinUsage(usageAnswer(0x06, content), 0x06);
    ASSERT_TRUE(usage.has_value());
    EXPECT_FALSE(usage->transportAuthId.has_value());
}

TEST(SdoPinUsage, AbsentTransportIdentifierMeansNotInTransport)
{
    const Bytes content = field({0x80}, {0x06}) + field({0x81}, {0x06});
    const auto usage = parseSdoPinUsage(usageAnswer(0x06, content), 0x06);
    ASSERT_TRUE(usage.has_value());
    EXPECT_FALSE(usage->transportAuthId.has_value());
    EXPECT_EQ(usage->maxLength, 6);
}

TEST(SdoPinUsage, EmptyTemplateIsReadAndCarriesNothing)
{
    // Read, with nothing in it -- not the same as an answer that was refused.
    const auto usage = parseSdoPinUsage(usageAnswer(0x06, {}), 0x06);
    ASSERT_TRUE(usage.has_value());
    EXPECT_FALSE(usage->transportAuthId.has_value());
    EXPECT_FALSE(usage->minLength.has_value());
    EXPECT_FALSE(usage->maxLength.has_value());
    // Fields the parser does not read do not change that.
    const auto unknownOnly = parseSdoPinUsage(usageAnswer(0x06, field({0x82}, {0x01})), 0x06);
    ASSERT_TRUE(unknownOnly.has_value());
    EXPECT_FALSE(unknownOnly->maxLength.has_value());
}

TEST(SdoPinUsage, RefusesAWrongWrapper)
{
    const Bytes content = field({0x40}, {0x2C}) + field({0x80}, {0x06}) + field({0x81}, {0x06});
    EXPECT_FALSE(parseSdoPinUsage({}, 0x12).has_value());
    EXPECT_FALSE(parseSdoPinUsage(usageAnswer(0x13, content), 0x12).has_value());   // another object
    EXPECT_FALSE(parseSdoPinUsage(controlAnswer(0x12, content), 0x12).has_value()); // the control template
    EXPECT_FALSE(parseSdoPinUsage(field({0xBF, 0x80, 0x12}, field({0x7F, 0x41}, content)), 0x12).has_value());
    auto answer = usageAnswer(0x12, content);
    answer.pop_back();
    EXPECT_FALSE(parseSdoPinUsage(answer, 0x12).has_value());
}

TEST(SdoPinUsage, RefusesAFieldOfTheWrongLength)
{
    for (const Bytes& bad : {field({0x40}, {0x00, 0x2C}), field({0x80}, {}), field({0x81}, {0x00, 0x06})})
        EXPECT_FALSE(parseSdoPinUsage(usageAnswer(0x12, bad), 0x12).has_value()) << "field " << int{bad[0]};
    // Cut short inside the template, the lengths around it honest.
    const Bytes cut = field({0x40}, {0x2C}) + Bytes{0x80, 0x01};
    EXPECT_FALSE(parseSdoPinUsage(usageAnswer(0x12, cut), 0x12).has_value());
}
