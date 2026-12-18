// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>
#include <apdu.h>
#include <array>
#include <tlv.h>
#include <ber.h>
#include <text_encoding.h>
#include <smartcard/chunked_read.h>

#include "fake_pcsc_connection.h"

#include <algorithm>
#include <cstddef>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::SmartCard::Internal;

// --- APDU tests ---

// The even-INS READ BINARY addresses 15 bits; an offset past them must not
// be masked into one that reads the file's beginning again.
TEST(APDUTest, ReadBinaryRefusesAnOffsetPast15Bits)
{
    const auto last = readBinary(0x7FFF, 0x10);
    EXPECT_EQ(last.p1, 0x7F);
    EXPECT_EQ(last.p2, 0xFF);
    EXPECT_THROW((void)readBinary(0x8000, 0x10), std::invalid_argument);
}

// A length past a byte is the extended Le; 0 and 256 are the short Le 00.
TEST(APDUTest, ReadBinaryLengthPastAByteIsExtended)
{
    EXPECT_EQ(readBinary(0x0102, 20000).toBytes(), (std::vector<uint8_t>{0x00, 0xB0, 0x01, 0x02, 0x00, 0x4E, 0x20}));
    EXPECT_EQ(readBinary(0, 0).toBytes(), (std::vector<uint8_t>{0x00, 0xB0, 0x00, 0x00, 0x00}));
    EXPECT_EQ(readBinary(0, 256).toBytes(), (std::vector<uint8_t>{0x00, 0xB0, 0x00, 0x00, 0x00}));
    EXPECT_EQ(readBinary(0, 255).toBytes(), (std::vector<uint8_t>{0x00, 0xB0, 0x00, 0x00, 0xFF}));
}

TEST(APDUTest, VerifyPINCommand)
{
    std::array<uint8_t, 4> pin = {0x31, 0x32, 0x33, 0x34};
    auto cmd = LibreSCRS::SmartCard::Internal::verifyPIN(0x01, pin);
    auto bytes = cmd.toBytes();
    // CLA=0x00, INS=0x20, P1=0x00, P2=0x01, Lc=4, data=31323334, no Le
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x20);
    EXPECT_EQ(bytes[2], 0x00);
    EXPECT_EQ(bytes[3], 0x01);
    EXPECT_EQ(bytes[4], 0x04); // Lc
    EXPECT_EQ(bytes[5], 0x31);
    EXPECT_EQ(bytes[6], 0x32);
    EXPECT_EQ(bytes[7], 0x33);
    EXPECT_EQ(bytes[8], 0x34);
    EXPECT_EQ(bytes.size(), 9u); // 4 header + 1 Lc + 4 data, no Le
}

TEST(APDUTest, VerifyPINStatusCommand)
{
    auto cmd = LibreSCRS::SmartCard::Internal::verifyPINStatus(0x01);
    auto bytes = cmd.toBytes();
    // 4 header bytes + Le=0x00 (Le required for SM — Case 1 triggers 6988 on some cards)
    EXPECT_EQ(bytes.size(), 5u);
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x20);
    EXPECT_EQ(bytes[2], 0x00);
    EXPECT_EQ(bytes[3], 0x01);
    EXPECT_EQ(bytes[4], 0x00);
}

// The usage-parameter query for one object, next to the control-parameter one.
TEST(APDUTest, GetDataDoupCommand)
{
    const auto bytes = LibreSCRS::SmartCard::Internal::getDataDoup(0x12).toBytes();
    const std::vector<uint8_t> expected = {0x00, 0xCB, 0x3F, 0xFF, 0x0B, 0x4D, 0x09, 0x70, 0x07,
                                           0xBF, 0x80, 0x12, 0x03, 0x7F, 0x41, 0x80, 0x00};
    EXPECT_EQ(bytes, expected);
}

// Neither builder cuts the reference down: a key's is above 31 and goes out
// whole. Whoever wants fewer bits masks before asking.
TEST(APDUTest, ObjectQueriesCarryTheReferenceWhole)
{
    const auto control = LibreSCRS::SmartCard::Internal::getDataDocp(0x46).toBytes();
    const std::vector<uint8_t> expectedControl = {0x00, 0xCB, 0x3F, 0xFF, 0x0A, 0x4D, 0x08, 0x70,
                                                  0x06, 0xBF, 0x80, 0x46, 0x02, 0x62, 0x80, 0x00};
    EXPECT_EQ(control, expectedControl);
    const auto usage = LibreSCRS::SmartCard::Internal::getDataDoup(0x46).toBytes();
    ASSERT_GT(usage.size(), 11u);
    EXPECT_EQ(usage[9], 0xBF);
    EXPECT_EQ(usage[10], 0x80);
    EXPECT_EQ(usage[11], 0x46);
}

TEST(APDUTest, ChangeReferenceDataCommand)
{
    std::array<uint8_t, 4> oldPin = {0x31, 0x32, 0x33, 0x34};
    std::array<uint8_t, 4> newPin = {0x35, 0x36, 0x37, 0x38};
    auto cmd = LibreSCRS::SmartCard::Internal::changeReferenceData(0x01, oldPin, newPin);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x24); // INS
    EXPECT_EQ(bytes[2], 0x00);
    EXPECT_EQ(bytes[3], 0x01);
    EXPECT_EQ(bytes[4], 0x08); // Lc = 4+4
    EXPECT_EQ(bytes[5], 0x31);
    EXPECT_EQ(bytes[9], 0x35);
    EXPECT_EQ(bytes.size(), 13u); // 4 header + 1 Lc + 8 data, no Le
}

TEST(APDUTest, ChangeReferenceDataCommandDefaultP1IsByteIdentical)
{
    // Regression: extending changeReferenceData with a trailing defaulted P1
    // must not change a single byte of the pre-existing (no-P1-arg) call.
    std::array<uint8_t, 4> oldPin = {0x31, 0x32, 0x33, 0x34};
    std::array<uint8_t, 4> newPin = {0x35, 0x36, 0x37, 0x38};
    auto cmdDefault = LibreSCRS::SmartCard::Internal::changeReferenceData(0x01, oldPin, newPin);
    auto cmdExplicitZero = LibreSCRS::SmartCard::Internal::changeReferenceData(0x01, oldPin, newPin, 0x00);
    EXPECT_EQ(cmdDefault.toBytes(), cmdExplicitZero.toBytes());
    EXPECT_EQ(cmdDefault.toBytes()[2], 0x00); // P1
}

TEST(APDUTest, ChangeReferenceDataCommandExplicitP1)
{
    // Transport activation passes a non-zero P1; everything else is unchanged.
    std::array<uint8_t, 4> oldPin = {0x31, 0x32, 0x33, 0x34};
    std::array<uint8_t, 4> newPin = {0x35, 0x36, 0x37, 0x38};
    auto cmd = LibreSCRS::SmartCard::Internal::changeReferenceData(0x01, oldPin, newPin, 0x02);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x24); // INS
    EXPECT_EQ(bytes[2], 0x02); // P1 (caller-supplied)
    EXPECT_EQ(bytes[3], 0x01); // P2 = pinRef
    EXPECT_EQ(bytes[4], 0x08); // Lc = 4+4
    EXPECT_EQ(bytes[5], 0x31);
    EXPECT_EQ(bytes[9], 0x35);
    EXPECT_EQ(bytes.size(), 13u);
}

TEST(APDUTest, ResetRetryCounterCommandWithNewPin)
{
    std::array<uint8_t, 4> puk = {0x39, 0x38, 0x37, 0x36};
    std::array<uint8_t, 4> newPin = {0x31, 0x32, 0x33, 0x34};
    auto cmd = LibreSCRS::SmartCard::Internal::resetRetryCounter(0x03, 0x05, puk, newPin);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x2C);    // INS = RESET RETRY COUNTER
    EXPECT_EQ(bytes[2], 0x03);    // P1 (caller-supplied)
    EXPECT_EQ(bytes[3], 0x05);    // P2 = pinRef
    EXPECT_EQ(bytes[4], 0x08);    // Lc = 4 (puk) + 4 (newPin)
    EXPECT_EQ(bytes[5], 0x39);    // puk[0]
    EXPECT_EQ(bytes[9], 0x31);    // newPin[0]
    EXPECT_EQ(bytes.size(), 13u); // 4 header + 1 Lc + 8 data, no Le
}

TEST(APDUTest, ResetRetryCounterCommandResetOnly)
{
    // newPin omitted entirely: data field is PUK only.
    std::array<uint8_t, 4> puk = {0x39, 0x38, 0x37, 0x36};
    auto cmd = LibreSCRS::SmartCard::Internal::resetRetryCounter(0x01, 0x07, puk);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x2C);
    EXPECT_EQ(bytes[2], 0x01); // P1
    EXPECT_EQ(bytes[3], 0x07); // P2 = pinRef
    EXPECT_EQ(bytes[4], 0x04); // Lc = 4 (puk only)
    EXPECT_EQ(bytes[5], 0x39);
    EXPECT_EQ(bytes.size(), 9u); // 4 header + 1 Lc + 4 data, no Le
}

TEST(APDUTest, ResetRetryCounterCommandWithoutData)
{
    // Neither value given: the command is its header alone, with no Lc.
    auto cmd = LibreSCRS::SmartCard::Internal::resetRetryCounter(0x03, 0x92, {});
    EXPECT_TRUE(cmd.data.empty());
    EXPECT_FALSE(cmd.hasLe);
    auto bytes = cmd.toBytes();
    ASSERT_EQ(bytes.size(), 4u);
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x2C);
    EXPECT_EQ(bytes[2], 0x03); // P1
    EXPECT_EQ(bytes[3], 0x92); // P2 = pinRef
}

TEST(APDUTest, ActivateCommandWithObjectRef)
{
    std::array<uint8_t, 2> objRef = {0xAA, 0xBB};
    auto cmd = LibreSCRS::SmartCard::Internal::activate(0x04, 0x06, objRef);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x44); // INS = ACTIVATE
    EXPECT_EQ(bytes[2], 0x04); // P1 (caller-supplied)
    EXPECT_EQ(bytes[3], 0x06); // P2 (caller-supplied)
    EXPECT_EQ(bytes[4], 0x02); // Lc
    EXPECT_EQ(bytes[5], 0xAA);
    EXPECT_EQ(bytes[6], 0xBB);
    EXPECT_EQ(bytes.size(), 7u); // 4 header + 1 Lc + 2 data, no Le
}

TEST(APDUTest, ActivateCommandNoObjectRef)
{
    // No ref data: bare header, no Lc, no Le (Case 1).
    auto cmd = LibreSCRS::SmartCard::Internal::activate(0x04, 0x06);
    auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes.size(), 4u);
    EXPECT_EQ(bytes[0], 0x00);
    EXPECT_EQ(bytes[1], 0x44);
    EXPECT_EQ(bytes[2], 0x04);
    EXPECT_EQ(bytes[3], 0x06);
}

TEST(APDUTest, ActivateObjectCommand)
{
    // The command for a key object: its own class byte, the key's identifier as the data, no Le.
    const auto cmd = LibreSCRS::SmartCard::Internal::activateObject({0x00, 0x46});
    EXPECT_FALSE(cmd.hasLe);
    const auto bytes = cmd.toBytes();
    EXPECT_EQ(bytes, (std::vector<uint8_t>{0x80, 0x44, 0x00, 0x07, 0x02, 0x00, 0x46}));
}

TEST(APDUTest, ActivateObjectCarriesTheIdentifierVerbatim)
{
    const auto cmd = LibreSCRS::SmartCard::Internal::activateObject({0xAA, 0xBB});
    EXPECT_EQ(cmd.data, (std::vector<uint8_t>{0xAA, 0xBB}));
    EXPECT_EQ(cmd.cla, 0x80);
    EXPECT_EQ(cmd.ins, 0x44);
    EXPECT_EQ(cmd.p1, 0x00);
    EXPECT_EQ(cmd.p2, 0x07);
}

// --- TLV tests ---

TEST(TLVTest, ParseEmptyData)
{
    auto fields = parseTLV(nullptr, 0);
    EXPECT_TRUE(fields.empty());
}

TEST(TLVTest, ParseSingleField)
{
    // Tag 0x0001 (LE: 01 00), Length 0x0003 (LE: 03 00), Value "abc"
    const uint8_t data[] = {0x01, 0x00, 0x03, 0x00, 'a', 'b', 'c'};
    auto fields = parseTLV(data, sizeof(data));
    ASSERT_EQ(fields.size(), 1u);
    EXPECT_EQ(fields[0].tag, 0x0001);
    EXPECT_EQ(fields[0].asString(), "abc");
}

TEST(TLVTest, ParseMultipleFields)
{
    // Field 1: tag=0x0001, len=2, value="hi"
    // Field 2: tag=0x0002, len=3, value="bye"
    const uint8_t data[] = {0x01, 0x00, 0x02, 0x00, 'h', 'i', 0x02, 0x00, 0x03, 0x00, 'b', 'y', 'e'};
    auto fields = parseTLV(data, sizeof(data));
    ASSERT_EQ(fields.size(), 2u);
    EXPECT_EQ(fields[0].tag, 0x0001);
    EXPECT_EQ(fields[0].asString(), "hi");
    EXPECT_EQ(fields[1].tag, 0x0002);
    EXPECT_EQ(fields[1].asString(), "bye");
}

TEST(TLVTest, FindStringByTag)
{
    const uint8_t data[] = {0x01, 0x00, 0x02, 0x00, 'h', 'i', 0x02, 0x00, 0x03, 0x00, 'b', 'y', 'e'};
    auto fields = parseTLV(data, sizeof(data));
    EXPECT_EQ(findString(fields, 0x0002), "bye");
    EXPECT_EQ(findString(fields, 0x9999), "");
}

// --- BER-TLV tests ---

TEST(BERTest, ParseEmptyData)
{
    auto root = parseBER(nullptr, 0);
    EXPECT_TRUE(root.children.empty());
}

TEST(BERTest, ParsePrimitiveField)
{
    // Tag 0x81, Length 3, Value "abc"
    const uint8_t data[] = {0x81, 0x03, 'a', 'b', 'c'};
    auto root = parseBER(data, sizeof(data));
    ASSERT_EQ(root.children.size(), 1u);
    EXPECT_EQ(root.children[0].tag, 0x81u);
    EXPECT_EQ(root.children[0].asString(), "abc");
    EXPECT_FALSE(root.children[0].constructed);
}

// The non-throwing pair the two card-path reimplementations were folded onto.
// Both inputs below come from those reimplementations: the multi-byte tag the
// DOCP parser walked for itself, and the long-form lengths the secure-messaging
// TLV walk decoded for itself.
TEST(BERTest, TryParseTagReadsSingleAndMultiByteTags)
{
    const uint8_t single[] = {0x81, 0x00};
    auto t = tryParseTag(single, sizeof(single), 0);
    EXPECT_TRUE(t.ok);
    EXPECT_EQ(t.tag, 0x81u);
    EXPECT_EQ(t.next, 1u);

    // 0x7F 0x49: the low five bits of the first byte all set means the tag
    // continues, and the continuation ends on a byte without bit 7.
    const uint8_t multi[] = {0x7F, 0x49, 0x00};
    t = tryParseTag(multi, sizeof(multi), 0);
    EXPECT_TRUE(t.ok);
    EXPECT_EQ(t.tag, 0x7F49u);
    EXPECT_EQ(t.next, 2u);
}

TEST(BERTest, TryParseTagRefusesTruncatedAndOverlongTags)
{
    const uint8_t truncated[] = {0x7F};
    EXPECT_FALSE(tryParseTag(truncated, sizeof(truncated), 0).ok);

    // Every continuation byte carries bit 7, so the tag never ends.
    const uint8_t overlong[] = {0x7F, 0x81, 0x82, 0x83, 0x84, 0x85};
    EXPECT_FALSE(tryParseTag(overlong, sizeof(overlong), 0).ok);

    EXPECT_FALSE(tryParseTag(truncated, sizeof(truncated), 99).ok);
}

TEST(BERTest, TryParseLengthReadsShortAndLongForms)
{
    const uint8_t shortForm[] = {0x03};
    auto l = tryParseLength(shortForm, sizeof(shortForm), 0);
    EXPECT_TRUE(l.ok);
    EXPECT_EQ(l.length, 3u);
    EXPECT_EQ(l.next, 1u);

    const uint8_t oneByte[] = {0x81, 0x90};
    l = tryParseLength(oneByte, sizeof(oneByte), 0);
    EXPECT_TRUE(l.ok);
    EXPECT_EQ(l.length, 0x90u);
    EXPECT_EQ(l.next, 2u);

    const uint8_t twoByte[] = {0x82, 0x01, 0x00};
    l = tryParseLength(twoByte, sizeof(twoByte), 0);
    EXPECT_TRUE(l.ok);
    EXPECT_EQ(l.length, 256u);
    EXPECT_EQ(l.next, 3u);
}

TEST(BERTest, TryParseLengthRefusesIndefiniteOversizedAndTruncated)
{
    const uint8_t indefinite[] = {0x80, 0x01};
    EXPECT_FALSE(tryParseLength(indefinite, sizeof(indefinite), 0).ok);

    // Five length bytes: past the ceiling the decoder accepts.
    const uint8_t oversized[] = {0x85, 1, 2, 3, 4, 5};
    EXPECT_FALSE(tryParseLength(oversized, sizeof(oversized), 0).ok);

    const uint8_t truncated[] = {0x82, 0x01};
    EXPECT_FALSE(tryParseLength(truncated, sizeof(truncated), 0).ok);

    EXPECT_FALSE(tryParseLength(truncated, sizeof(truncated), 99).ok);
}

// The throwing pair is written over the pair above, so the same inputs must
// come back as exceptions rather than as a second decode with its own opinion.
TEST(BERTest, ThrowingPairRefusesExactlyWhatTheFlagPairRefuses)
{
    const uint8_t indefinite[] = {0x80, 0x01};
    std::size_t off = 0;
    EXPECT_THROW(parseLength(indefinite, sizeof(indefinite), off), std::runtime_error);

    const uint8_t truncatedTag[] = {0x7F};
    off = 0;
    EXPECT_THROW(parseTag(truncatedTag, sizeof(truncatedTag), off), std::runtime_error);

    // …and accepts what it accepts, advancing the caller's offset.
    const uint8_t twoByte[] = {0x82, 0x01, 0x00};
    off = 0;
    EXPECT_EQ(parseLength(twoByte, sizeof(twoByte), off), 256u);
    EXPECT_EQ(off, 3u);
}

// The encoder at every boundary where the form changes. Each length is also
// read back through the decoder: the two must agree on every form.
TEST(BERTest, AppendLengthWritesTheShortestFormAtEveryBoundary)
{
    struct Case
    {
        std::size_t length;
        std::vector<uint8_t> encoded;
    };
    const std::vector<Case> cases = {
        {0x00, {0x00}},
        {0x7F, {0x7F}},
        {0x80, {0x81, 0x80}},
        {0xFF, {0x81, 0xFF}},
        {0x100, {0x82, 0x01, 0x00}},
        {0xFFFF, {0x82, 0xFF, 0xFF}},
        {0x10000, {0x83, 0x01, 0x00, 0x00}},
        {0xFFFFFF, {0x83, 0xFF, 0xFF, 0xFF}},
        {0x1000000, {0x84, 0x01, 0x00, 0x00, 0x00}},
        {0xFFFFFFFF, {0x84, 0xFF, 0xFF, 0xFF, 0xFF}},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.length);
        std::vector<uint8_t> out{0xAA};
        appendLength(out, c.length);
        std::vector<uint8_t> expected{0xAA};
        expected.insert(expected.end(), c.encoded.begin(), c.encoded.end());
        EXPECT_EQ(out, expected);

        const auto back = tryParseLength(c.encoded.data(), c.encoded.size(), 0);
        ASSERT_TRUE(back.ok);
        EXPECT_EQ(back.length, c.length);
        EXPECT_EQ(back.next, c.encoded.size());
    }
}

// A length the decoder could not read back is refused, not cut down to the
// octets that fit: a truncated length would describe a different object.
TEST(BERTest, AppendLengthRefusesWhatFourOctetsCannotHold)
{
    if constexpr (sizeof(std::size_t) > 4) {
        std::vector<uint8_t> out;
        EXPECT_THROW(appendLength(out, std::size_t{1} << 32), std::length_error);
        EXPECT_TRUE(out.empty());
    } else {
        GTEST_SKIP() << "size_t cannot hold a length past four octets on this target";
    }
}

TEST(BERTest, BuildTlvWritesEveryTagOctetAndTheLength)
{
    const std::vector<uint8_t> one{0x42};
    EXPECT_EQ(buildTlv(0x86, one), (std::vector<uint8_t>{0x86, 0x01, 0x42}));
    EXPECT_EQ(buildTlv(0x7F49, one), (std::vector<uint8_t>{0x7F, 0x49, 0x01, 0x42}));
    EXPECT_EQ(buildTlv(0x5F1F, {}), (std::vector<uint8_t>{0x5F, 0x1F, 0x00}));

    const std::vector<uint8_t> big(0x100, 0x5A);
    const auto tlv = buildTlv(0x7C, big);
    ASSERT_EQ(tlv.size(), 4u + big.size());
    EXPECT_EQ((std::vector<uint8_t>(tlv.begin(), tlv.begin() + 4)), (std::vector<uint8_t>{0x7C, 0x82, 0x01, 0x00}));

    // The tag reads back through the decoder's own tag parse.
    const auto parsedTag = tryParseTag(tlv.data(), tlv.size(), 0);
    ASSERT_TRUE(parsedTag.ok);
    EXPECT_EQ(parsedTag.tag, 0x7Cu);
    const auto twoOctet = buildTlv(0x7F49, one);
    const auto parsedTwo = tryParseTag(twoOctet.data(), twoOctet.size(), 0);
    ASSERT_TRUE(parsedTwo.ok);
    EXPECT_EQ(parsedTwo.tag, 0x7F49u);
}

// The 0x00-padded TLV sequence the secure-messaging walk handles: padding
// between objects is skipped, and the objects on either side still parse.
TEST(BERTest, ParsePaddingBetweenFields)
{
    const uint8_t data[] = {0x81, 0x01, 'a', 0x00, 0x00, 0x82, 0x01, 'b'};
    auto root = parseBER(data, sizeof(data));
    ASSERT_EQ(root.children.size(), 2u);
    EXPECT_EQ(root.children[0].tag, 0x81u);
    EXPECT_EQ(root.children[0].asString(), "a");
    EXPECT_EQ(root.children[1].tag, 0x82u);
    EXPECT_EQ(root.children[1].asString(), "b");
}

TEST(BERTest, MergeBERTrees)
{
    const uint8_t data1[] = {0x81, 0x01, 'a'};
    const uint8_t data2[] = {0x82, 0x01, 'b'};
    auto tree1 = parseBER(data1, sizeof(data1));
    auto tree2 = parseBER(data2, sizeof(data2));
    mergeBER(tree1, tree2);
    ASSERT_EQ(tree1.children.size(), 2u);
    EXPECT_EQ(tree1.children[0].tag, 0x81u);
    EXPECT_EQ(tree1.children[1].tag, 0x82u);
}

// --- Chunked file reader: the cap on a card-chosen allocation ---
//
// readChunkedFile allocates whatever the file header declares, and the header
// is card-controlled bytes that arrive before anything has authenticated the
// card. The hostile header below is read from fuzz/corpus/, so the fuzz seed
// and this regression case cannot drift apart.
//
// Every case here asserts the number of recorded commands as well as the
// refusal. Without that second assertion the suite would pass for an
// implementation that reserves four gigabytes first and complains afterwards,
// which is the defect being closed.

namespace {

std::vector<uint8_t> readChunkedReadCorpus(const std::string& leaf)
{
    const std::string path = std::string(LIBRESCRS_FUZZ_CORPUS_DIR) + "/chunked_read/" + leaf;
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.good()) << "corpus file missing: " << path;
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_FALSE(bytes.empty()) << "corpus file empty: " << path;
    return bytes;
}

/// Serves READ BINARY out of a flat card image; past the end it answers with a
/// successful empty read, the way the loop expects EOF to arrive.
LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection::ResponseFn imageResponder(std::vector<uint8_t> image)
{
    return [image = std::move(image)](const APDUCommand& cmd) {
        APDUResponse resp;
        resp.sw1 = 0x90;
        resp.sw2 = 0x00;
        const size_t offset = (static_cast<size_t>(cmd.p1) << 8) | cmd.p2;
        if (offset >= image.size()) {
            return resp;
        }
        const size_t want = cmd.le == 0 ? 256u : cmd.le;
        const size_t have = std::min(want, image.size() - offset);
        resp.data.assign(image.begin() + static_cast<ptrdiff_t>(offset),
                         image.begin() + static_cast<ptrdiff_t>(offset + have));
        return resp;
    };
}

/// The custom parser shape: eight-byte header, little-endian u32 body length
/// at offset 0. A caller-supplied parser is free to return any length, which
/// is why the cap cannot live in HeaderLengthSpec.
std::optional<HeaderParseResult> parseLeU32Header(std::span<const uint8_t> hdr)
{
    if (hdr.size() < 8) {
        return std::nullopt;
    }
    size_t declared = 0;
    for (int i = 0; i < 4; ++i) {
        declared |= static_cast<size_t>(hdr[i]) << (8 * i);
    }
    return HeaderParseResult{8, declared};
}

} // namespace

TEST(ChunkedReadTest, CustomHeaderParserCannotOutrunTheReadCap)
{
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(imageResponder(readChunkedReadCorpus("cr_header_declares_4gib.bin")));

    ChunkedReadOptions opts;
    opts.headerSpec.headerSize = 8;
    opts.errorPrefix = "cap";
    opts.parseHeader = parseLeU32Header;

    EXPECT_THROW((void)readChunkedFile(conn, opts), std::runtime_error);
    // One command: the header read. No body was ever asked for, so nothing
    // was reserved for it either.
    EXPECT_EQ(conn.history().size(), 1u);
}

TEST(ChunkedReadTest, DefaultHeaderSpecRefusesBeyondTheDefaultCap)
{
    // Four length octets at offset 4 of an eight-byte header: 32 MiB declared.
    std::vector<uint8_t> image = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(imageResponder(image));

    ChunkedReadOptions opts;
    opts.headerSpec.headerSize = 8;
    opts.headerSpec.lengthOffset = 4;
    opts.headerSpec.lengthBytes = 4;
    opts.errorPrefix = "cap";

    EXPECT_THROW((void)readChunkedFile(conn, opts), std::runtime_error);
    EXPECT_EQ(conn.history().size(), 1u);
}

TEST(ChunkedReadTest, CallerCapTighterThanTheDefaultStillBites)
{
    // 128 KiB declared, under the default ceiling but over the 64 KiB a
    // caller reading eID files sets for itself.
    std::vector<uint8_t> image = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00};
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(imageResponder(image));

    ChunkedReadOptions opts;
    opts.headerSpec.headerSize = 8;
    opts.headerSpec.lengthOffset = 4;
    opts.headerSpec.lengthBytes = 4;
    opts.maxTotalBytes = 64 * 1024;
    opts.errorPrefix = "cap";

    EXPECT_THROW((void)readChunkedFile(conn, opts), std::runtime_error);
    EXPECT_EQ(conn.history().size(), 1u);
}

TEST(ChunkedReadTest, ReadUnderTheCapStillReturnsTheFile)
{
    // Guards the three cases above: a ceiling that refused everything would
    // satisfy them and ship a reader that reads nothing.
    std::vector<uint8_t> image = {0x00, 0x00, 0x04, 0x00};
    image.insert(image.end(), 4u, 0x41);
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(imageResponder(image));

    ChunkedReadOptions opts;
    opts.errorPrefix = "cap";

    const auto body = readChunkedFile(conn, opts);
    EXPECT_EQ(body, std::vector<uint8_t>(4u, 0x41));
    EXPECT_GT(conn.history().size(), 1u);
}

// --- Chunked file reader: asks for the whole remaining file ---

namespace {

/// A 4-byte header (length word LE at offset 2) followed by a patterned body.
std::vector<uint8_t> headedImage(size_t bodyLen)
{
    std::vector<uint8_t> image = {0x00, 0x00, static_cast<uint8_t>(bodyLen & 0xFF),
                                  static_cast<uint8_t>((bodyLen >> 8) & 0xFF)};
    for (size_t i = 0; i < bodyLen; ++i)
        image.push_back(static_cast<uint8_t>((i * 7 + 3) & 0xFF));
    return image;
}

/// Like imageResponder but a single answer carries at most `perAnswer` bytes,
/// the way a card (or a transport that shrank the Le) answers a longer ask.
LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection::ResponseFn shortAnswerResponder(std::vector<uint8_t> image,
                                                                                           size_t perAnswer)
{
    return [image = std::move(image), perAnswer](const APDUCommand& cmd) {
        APDUResponse resp;
        resp.sw1 = 0x90;
        resp.sw2 = 0x00;
        const size_t offset = (static_cast<size_t>(cmd.p1) << 8) | cmd.p2;
        if (offset >= image.size())
            return resp;
        const size_t want = cmd.le == 0 ? 256u : cmd.le;
        const size_t have = std::min({want, perAnswer, image.size() - offset});
        resp.data.assign(image.begin() + static_cast<ptrdiff_t>(offset),
                         image.begin() + static_cast<ptrdiff_t>(offset + have));
        return resp;
    };
}

} // namespace

TEST(ChunkedReadTest, KnownLengthIsAskedForInOneCommand)
{
    const auto image = headedImage(30000);
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(imageResponder(image));

    ChunkedReadOptions opts;
    opts.errorPrefix = "whole";

    const auto body = readChunkedFile(conn, opts);
    EXPECT_EQ(body, std::vector<uint8_t>(image.begin() + 4, image.end()));
    ASSERT_EQ(conn.history().size(), 2u); // header, then the whole body
    EXPECT_EQ(conn.history()[1].le, 30000u);
}

TEST(ChunkedReadTest, ShortAnswersAdvanceByTheirOwnLength)
{
    const auto image = headedImage(2048);
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(shortAnswerResponder(image, 958));

    ChunkedReadOptions opts;
    opts.errorPrefix = "short";

    const auto body = readChunkedFile(conn, opts);
    EXPECT_EQ(body, std::vector<uint8_t>(image.begin() + 4, image.end()));
    ASSERT_EQ(conn.history().size(), 4u); // header + 958 + 958 + 132
    EXPECT_EQ(conn.history()[1].le, 2048u);
    EXPECT_EQ(conn.history()[2].le, 2048u - 958u);
    EXPECT_EQ(conn.history()[3].le, 2048u - 2u * 958u);
}

TEST(ChunkedReadTest, OffsetBeyondFifteenBitsStillThrows)
{
    // The even-INS offset is 15 bits wide; a card that answers in pieces long
    // enough to carry the read past it is refused rather than wrapped.
    const auto image = headedImage(50000);
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    conn.setResponder(shortAnswerResponder(image, 10000));

    ChunkedReadOptions opts;
    opts.errorPrefix = "wrap";

    EXPECT_THROW((void)readChunkedFile(conn, opts), std::runtime_error);
}

TEST(ChunkedReadTest, FallbackLengthAppliesAfterARefusedRead)
{
    const auto image = headedImage(1000);
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    auto serve = imageResponder(image);
    conn.setResponder([&](const APDUCommand& cmd) -> decltype(serve(cmd)) {
        if (cmd.le > 100) {
            APDUResponse refused;
            refused.sw1 = 0x67;
            refused.sw2 = 0x00;
            return refused;
        }
        return serve(cmd);
    });

    ChunkedReadOptions opts;
    opts.fallbackChunkSize = 100;
    opts.errorPrefix = "fallback";

    const auto body = readChunkedFile(conn, opts);
    EXPECT_EQ(body, std::vector<uint8_t>(image.begin() + 4, image.end()));
    ASSERT_GE(conn.history().size(), 3u);
    EXPECT_EQ(conn.history()[1].le, 1000u); // refused
    EXPECT_EQ(conn.history()[2].le, 100u);
}

// --- UTF-16LE decoder ---

TEST(TextEncodingTest, DecodesAsciiCyrillicAndLatinExtended)
{
    // "A", "Ј" (U+0408), "š" (U+0161)
    const std::vector<uint8_t> in = {0x41, 0x00, 0x08, 0x04, 0x61, 0x01};
    EXPECT_EQ(decodeUtf16Le(in), "A\xD0\x88\xC5\xA1");
}

TEST(TextEncodingTest, DropsATrailingOddByte)
{
    const std::vector<uint8_t> in = {0x31, 0x00, 0x32};
    EXPECT_EQ(decodeUtf16Le(in), "1");
}

TEST(TextEncodingTest, EmptyInputGivesEmptyString)
{
    EXPECT_TRUE(decodeUtf16Le(std::vector<uint8_t>{}).empty());
}
