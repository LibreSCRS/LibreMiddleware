// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The card layer reading security data objects: a PIN's and a key's own
// object from the DF it lives in, and the bounded search for the
// authentication-state object that defines an identifier. No hardware and no
// plugin: a PKCS15Card over the scripted card that models the access rules,
// so an object asked for in the wrong DF or under the wrong tag is refused by
// the card the way a card refuses it.
//
// Then the same card behind the pkcs15 plugin: the PIN list of a card whose
// family row is confirmed by reading one of its PIN objects, what a card that
// only carries the same label gets (nothing it would not get under another
// label), and what one session remembers between calls.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>

#include "fake_pcsc_connection.h"
#include "pkcs15_card.h"
#include "pkcs15_types.h"

#include "Pkcs15PluginRig.h"
#include "Pkcs15CardStateRig.h"
#include "ScriptedSdoCard.h"
#include "fixtures/pkcs15_existing_rows_keys.h"

#include <apdu.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection;
using LibreSCRS::SmartCard::AppletAid;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::derTlv;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::measuredShapeBCard;
using LibreSCRS::TestSupport::ScriptedSdoCard;

using Bytes = std::vector<std::uint8_t>;
using Log = std::vector<APDUCommand>;

constexpr std::uint16_t kMf = 0x3F00;
constexpr std::uint16_t kApplicationDf = 0x5015;
constexpr std::uint16_t kSignatureDf = 0x0DF5;

// Where the objects of the measured card live, as the reader is told: absolute, without the leading 3F00.
const Bytes kInMf = {};
const Bytes kInSignatureDf = {0x0D, 0xF5};
const Bytes kInApplicationDf = {0x50, 0x15};

// References as the directories name them.
constexpr std::uint8_t kUserPinRef = 0x86;
constexpr std::uint8_t kSignaturePinRef = 0x92;
constexpr std::uint8_t kSignatureKeyRef = 0x46;

// A PKCS15Card's channel over the scripted card. A test may answer a command itself, in the card's place.
struct SdoReaderRig
{
    ScriptedSdoCard card = measuredShapeBCard();
    std::function<std::optional<APDUResponse>(const APDUCommand&)> answerInstead;
    FakePCSCConnection conn;
    PlainChannel channel{conn, AppletAid{}};

    SdoReaderRig()
    {
        conn.setResponder([this](const APDUCommand& cmd) -> APDUResponse {
            if (answerInstead) {
                if (auto answer = answerInstead(cmd))
                    return std::move(*answer);
            }
            return card(cmd);
        });
    }
    SdoReaderRig(const SdoReaderRig&) = delete;
    SdoReaderRig& operator=(const SdoReaderRig&) = delete;

    [[nodiscard]] const Log& log() const
    {
        return conn.history();
    }
};

constexpr std::chrono::milliseconds kBudget = pkcs15::PKCS15Card::kAuthStateSearchBudget;

// The measured card holds objects in its root that it never shows, some of them at numbers a search asks for, and
// a search ends at the first of those. This takes them away, for the tests that are about a search that goes
// through a whole DF: the root then answers "no such object" wherever it shows nothing.
void showEveryNumberOfTheRoot(ScriptedSdoCard& card)
{
    std::erase_if(card.objects[kMf],
                  [](const auto& entry) { return entry.second.kind == ScriptedSdoCard::Kind::Unreadable; });
}

pkcs15::PinInfo pinNamed(std::uint8_t reference)
{
    pkcs15::PinInfo pin;
    pin.pinReference = reference;
    pin.initialized = true;
    return pin;
}

// The two queries as they were measured on the wire, written out here and not taken from the library's builders.
bool isControlQuery(const APDUCommand& cmd)
{
    const auto& q = cmd.data;
    return cmd.cla == 0x00 && cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF && cmd.hasLe && q.size() == 10 &&
           q[0] == 0x4D && q[1] == 0x08 && q[2] == 0x70 && q[3] == 0x06 && q[4] == 0xBF && q[5] == 0x80 &&
           q[7] == 0x02 && q[8] == 0x62 && q[9] == 0x80;
}

bool isUsageQuery(const APDUCommand& cmd)
{
    const auto& q = cmd.data;
    return cmd.cla == 0x00 && cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF && cmd.hasLe && q.size() == 11 &&
           q[0] == 0x4D && q[1] == 0x09 && q[2] == 0x70 && q[3] == 0x07 && q[4] == 0xBF && q[5] == 0x80 &&
           q[7] == 0x03 && q[8] == 0x7F && q[9] == 0x41 && q[10] == 0x80;
}

std::size_t getDataCount(const Log& log)
{
    return static_cast<std::size_t>(
        std::count_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0xCB; }));
}

// The object each GET DATA of @p log named, in order. A GET DATA that is neither of the two queries is FF.
Bytes queriedObjects(const Log& log)
{
    Bytes out;
    for (const auto& cmd : log) {
        if (cmd.ins == 0xCB)
            out.push_back(isControlQuery(cmd) || isUsageQuery(cmd) ? cmd.data[6] : std::uint8_t{0xFF});
    }
    return out;
}

// The FIDs of the SELECTs by file identifier that stand directly before the first GET DATA of @p log.
std::vector<std::uint16_t> fidsSelectedRightBeforeTheFirstQuery(const Log& log)
{
    const auto first = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0xCB; });
    auto from = first;
    while (from != log.begin()) {
        const auto& before = *(from - 1);
        if (before.ins != 0xA4 || before.p1 != 0x00 || before.data.size() != 2)
            break;
        --from;
    }
    std::vector<std::uint16_t> out;
    for (auto it = from; it != first; ++it)
        out.push_back(static_cast<std::uint16_t>((it->data[0] << 8) | it->data[1]));
    return out;
}

// A well-formed answer to the control query for @p orf: an object of @p typeField whose identifier ends in
// @p identifierLow.
APDUResponse controlAnswer(std::uint8_t orf, const Bytes& typeField, std::uint8_t identifierLow)
{
    const Bytes control = derTlv(
        0x62, joined({derTlv(0x82, typeField), derTlv(0x83, {0x00, identifierLow}), derTlv(0x86, {0x00, 0x00})}));
    Bytes object = {0xBF, 0x80, orf, static_cast<std::uint8_t>(control.size())};
    object.insert(object.end(), control.begin(), control.end());
    return APDUResponse{derTlv(0x70, object), 0x90, 0x00};
}

void expectSameObject(const pkcs15::SdoObject& a, const pkcs15::SdoObject& b)
{
    EXPECT_EQ(a.df, b.df);
    EXPECT_EQ(a.type, b.type);
    EXPECT_EQ(a.authId, b.authId);
    EXPECT_EQ(a.sdoId, b.sdoId);
    EXPECT_EQ(a.acl, b.acl);
    EXPECT_EQ(a.operation, b.operation);
    EXPECT_EQ(a.crts, b.crts);
}

using StateKey = std::pair<Bytes, std::uint8_t>;
using Kind = pkcs15::SdoSearchOutcome::Kind;

} // namespace

// ---------------------------------------------------------------------------
// A PIN's own object.
// ---------------------------------------------------------------------------

TEST(Pkcs15SdoRead, ReadsAGlobalPinFromTheMasterFile)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readPinObject(pinNamed(kUserPinRef), kInMf);

    // The application is selected first; the object is asked for with the root current, not the application DF.
    ASSERT_FALSE(rig.log().empty());
    EXPECT_EQ(rig.log().front().ins, 0xA4);
    EXPECT_EQ(rig.log().front().p1, 0x04);
    EXPECT_EQ(fidsSelectedRightBeforeTheFirstQuery(rig.log()), (std::vector<std::uint16_t>{kMf}));
    EXPECT_EQ(rig.card.currentDf(), kMf);
    // Control part under the reference without its top bit, then the usage part of the same object.
    EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x06, 0x06}));

    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1041);
    EXPECT_EQ(object->authId, 0x06);
    EXPECT_EQ(object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x06}));
    EXPECT_TRUE(object->df.empty());
    EXPECT_EQ(object->acl, (Bytes{0x00, 0x13, 0x13, 0x00, 0x0C}));
    EXPECT_EQ(object->counters.retriesLeft, 3);
    EXPECT_EQ(object->counters.retriesMax, 3);
    EXPECT_FALSE(object->counters.unblocksLeft.has_value());
    ASSERT_TRUE(object->usage.has_value());
    EXPECT_FALSE(object->usage->transportAuthId.has_value());
    EXPECT_EQ(object->usage->minLength, 6);
    EXPECT_EQ(object->usage->maxLength, 6);
}

TEST(Pkcs15SdoRead, ReadsADfLocalPinFromItsDf)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf);

    EXPECT_EQ(fidsSelectedRightBeforeTheFirstQuery(rig.log()), (std::vector<std::uint16_t>{kMf, kSignatureDf}));
    EXPECT_EQ(rig.card.currentDf(), kSignatureDf);
    const auto queries = queriedObjects(rig.log());
    ASSERT_EQ(queries, (Bytes{0x12, 0x12}));
    // The control query, then the usage query.
    Log sent;
    std::copy_if(rig.log().begin(), rig.log().end(), std::back_inserter(sent),
                 [](const APDUCommand& c) { return c.ins == 0xCB; });
    EXPECT_TRUE(isControlQuery(sent[0]));
    EXPECT_TRUE(isUsageQuery(sent[1]));

    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1041);
    EXPECT_EQ(object->authId, 0x22);
    EXPECT_EQ(object->df, kInSignatureDf);
    EXPECT_EQ(object->lifeCycle, 0x05);
    EXPECT_EQ(object->counters.retriesLeft, 3);
    EXPECT_EQ(object->counters.unblocksLeft, 20);
    ASSERT_TRUE(object->usage.has_value());
    EXPECT_EQ(object->usage->transportAuthId, 0x2C);
}

// The same object asked for in another DF is not there: the DF is the caller's word, and it is followed.
TEST(Pkcs15SdoRead, PinAskedForInAnotherDfIsNotRead)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    EXPECT_FALSE(card.readPinObject(pinNamed(kSignaturePinRef), kInMf).has_value());
    // One query, answered "no such object"; no usage query follows a control part that was not read.
    EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x12}));
}

TEST(Pkcs15SdoRead, ControlWithoutUsageIsStillReturned)
{
    SdoReaderRig rig;
    rig.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isUsageQuery(cmd))
            return APDUResponse{{}, 0x69, 0x82};
        return std::nullopt;
    };
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf);

    EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x12, 0x12}));
    ASSERT_TRUE(object.has_value());
    EXPECT_FALSE(object->usage.has_value());
    EXPECT_EQ(object->counters.retriesLeft, 3);
    EXPECT_EQ(object->counters.retriesMax, 3);
    EXPECT_EQ(object->counters.unblocksLeft, 20);
}

// A usage answer naming another object is the same "not read" as a refused one.
TEST(Pkcs15SdoRead, UsageOfAnotherObjectIsNotTaken)
{
    // The usage part of object 12, then of object 13: well-formed, with a transport identifier.
    for (const std::uint8_t answered : {0x12, 0x13}) {
        SdoReaderRig rig;
        rig.answerInstead = [answered](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isUsageQuery(cmd)) {
                return APDUResponse{
                    {0x70, 0x0A, 0xBF, 0x80, answered, 0x06, 0x7F, 0x41, 0x03, 0x40, 0x01, 0x2E}, 0x90, 0x00};
            }
            return std::nullopt;
        };
        pkcs15::PKCS15Card card(rig.channel);

        const auto object = card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf);

        ASSERT_TRUE(object.has_value());
        if (answered == 0x12) {
            ASSERT_TRUE(object->usage.has_value());
            EXPECT_EQ(object->usage->transportAuthId, 0x2E);
        } else {
            EXPECT_FALSE(object->usage.has_value());
        }
    }
}

TEST(Pkcs15SdoRead, ReferenceWithBit5Or6IsNotRead)
{
    for (const std::uint8_t reference : {0x26, 0x46, 0xA6, 0xE6}) {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);

        EXPECT_FALSE(card.readPinObject(pinNamed(reference), kInMf).has_value()) << "reference " << +reference;
        EXPECT_EQ(getDataCount(rig.log()), 0u) << "reference " << +reference;
    }
}

// ---------------------------------------------------------------------------
// A key's own object.
// ---------------------------------------------------------------------------

TEST(Pkcs15SdoRead, KeyTagIsNotMasked)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readKeyObject(kSignatureKeyRef, kInSignatureDf);

    EXPECT_EQ(fidsSelectedRightBeforeTheFirstQuery(rig.log()), (std::vector<std::uint16_t>{kMf, kSignatureDf}));
    // One control query under the key reference as it is. 46 cut to five bits is 06, another object's number.
    EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x46}));
    ASSERT_EQ(getDataCount(rig.log()), 1u);

    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x105B);
    EXPECT_EQ(object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x46}));
    EXPECT_EQ(object->df, kInSignatureDf);
    EXPECT_EQ(object->lifeCycle, 0x04);
    EXPECT_FALSE(object->authId.has_value());
    EXPECT_FALSE(object->usage.has_value());
    EXPECT_EQ(object->acl, (Bytes{0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x22, 0xFF, 0xFF, 0x22}));
}

TEST(Pkcs15SdoRead, ReadsAKeyOfTheApplicationDf)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readKeyObject(0x47, kInApplicationDf);

    // The application DF is reached from the root like any other, although selecting the application made it
    // current already.
    EXPECT_EQ(fidsSelectedRightBeforeTheFirstQuery(rig.log()), (std::vector<std::uint16_t>{kMf, kApplicationDf}));
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x105B);
    EXPECT_EQ(object->df, kInApplicationDf);
    EXPECT_FALSE(object->lifeCycle.has_value()); // this key carries no life cycle
}

TEST(Pkcs15SdoRead, KeyReferenceAboveTheObjectRangeIsNotRead)
{
    for (const std::uint8_t reference : {0x80, 0xC6, 0xFF}) {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);

        EXPECT_FALSE(card.readKeyObject(reference, kInSignatureDf).has_value()) << "reference " << +reference;
        EXPECT_EQ(getDataCount(rig.log()), 0u) << "reference " << +reference;
    }
}

TEST(Pkcs15SdoRead, StateIsReadFreshEveryTime)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto before = card.readKeyObject(kSignatureKeyRef, kInSignatureDf);
    ASSERT_TRUE(before.has_value());
    EXPECT_EQ(before->lifeCycle, 0x04);

    rig.card.setKeyLcs(0x05);
    const auto after = card.readKeyObject(kSignatureKeyRef, kInSignatureDf);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->lifeCycle, 0x05);
    EXPECT_EQ(getDataCount(rig.log()), 2u);

    // The same for a PIN: its counters come from the card each time.
    const auto pinBefore = card.readPinObject(pinNamed(kUserPinRef), kInMf);
    rig.card.setRetries(kUserPinRef, 1);
    const auto pinAfter = card.readPinObject(pinNamed(kUserPinRef), kInMf);
    ASSERT_TRUE(pinBefore.has_value());
    ASSERT_TRUE(pinAfter.has_value());
    EXPECT_EQ(pinBefore->counters.retriesLeft, 3);
    EXPECT_EQ(pinAfter->counters.retriesLeft, 1);
}

// ---------------------------------------------------------------------------
// What is not the object asked for is not read.
// ---------------------------------------------------------------------------

TEST(Pkcs15SdoRead, WrongObjectIsNotRead)
{
    const Bytes pinType = {0x10, 0x41, 0x06};
    const Bytes keyType = {0x10, 0x5B};
    const auto answering = [](APDUResponse answer) {
        return [answer](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isControlQuery(cmd))
                return answer;
            return std::nullopt;
        };
    };

    {
        // The answers below differ from this one in one thing each: this one is read.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x06, pinType, 0x06));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_TRUE(card.readPinObject(pinNamed(kUserPinRef), kInMf).has_value());
    }
    {
        // A key object where the PIN was asked for.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x06, keyType, 0x06));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(kUserPinRef), kInMf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x06})); // and its usage part is not asked for
    }
    {
        // A PIN object whose identifier names another object.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x06, pinType, 0x07));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(kUserPinRef), kInMf).has_value());
    }
    {
        // An authentication state where the PIN was asked for.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x06, {0x10, 0x43, 0x06, 0x0C, 0xA4, 0x08, 0x00, 0x22}, 0x06));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(kUserPinRef), kInMf).has_value());
    }
    {
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x46, keyType, 0x46));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_TRUE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());
    }
    {
        // A PIN object where the key was asked for.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x46, pinType, 0x46));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());
    }
    {
        // A key object whose identifier names another object.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x46, keyType, 0x06));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());
    }
    {
        // An object of a type that is neither a private key nor a key pair.
        SdoReaderRig rig;
        rig.answerInstead = answering(controlAnswer(0x46, {0x10, 0x52}, 0x46));
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());
    }
    {
        // The card itself holding a key at the number the PIN was asked for under.
        SdoReaderRig rig;
        auto& held = rig.card.object(kSignatureDf, 0x12);
        held = rig.card.object(kSignatureDf, 0x46);
        held.orf = 0x12;
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x12}));
    }
}

// A PIN's type field is its two type bytes and the identifier it grants: three bytes, no fewer and no more.
TEST(Pkcs15SdoRead, PinTypeFieldOfAnotherLengthIsNotRead)
{
    const Bytes whole = {0x10, 0x41, 0x06};
    const Bytes withoutIdentifier = {0x10, 0x41};
    const Bytes withOneByteMore = {0x10, 0x41, 0x06, 0x0C};
    for (const Bytes& typeField : {whole, withoutIdentifier, withOneByteMore}) {
        SdoReaderRig rig;
        rig.answerInstead = [typeField](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isControlQuery(cmd))
                return controlAnswer(0x06, typeField, 0x06);
            return std::nullopt;
        };
        pkcs15::PKCS15Card card(rig.channel);

        const auto object = card.readPinObject(pinNamed(kUserPinRef), kInMf);

        EXPECT_EQ(object.has_value(), typeField.size() == 3) << "type field of " << typeField.size() << " bytes";
        // Its usage part is asked for only once the control part was read.
        EXPECT_EQ(getDataCount(rig.log()), typeField.size() == 3 ? 2u : 1u);
    }
}

TEST(Pkcs15SdoRead, EveryPrivateKeyAndKeyPairTypeIsAKey)
{
    for (const std::uint8_t typeLow : {0x51, 0x53, 0x59, 0x5B}) {
        SdoReaderRig rig;
        rig.answerInstead = [typeLow](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isControlQuery(cmd))
                return controlAnswer(0x46, {0x10, typeLow}, 0x46);
            return std::nullopt;
        };
        pkcs15::PKCS15Card card(rig.channel);

        const auto object = card.readKeyObject(kSignatureKeyRef, kInSignatureDf);
        ASSERT_TRUE(object.has_value()) << "type 10 " << +typeLow;
        EXPECT_EQ(object->type, 0x1000 | typeLow);
    }
}

TEST(Pkcs15SdoRead, ClosedObjectIsNotRead)
{
    {
        // 6982: the card holds the object and does not show it.
        SdoReaderRig rig;
        rig.card.closeObject(kMf, 0x06);
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(kUserPinRef), kInMf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x06}));
    }
    {
        // 6A88: the DF holds no object of that number.
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readPinObject(pinNamed(0x87), kInMf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x07}));
    }
    {
        SdoReaderRig rig;
        rig.card.closeObject(kSignatureDf, 0x46);
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x46}));
    }
    {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        EXPECT_FALSE(card.readKeyObject(0x48, kInSignatureDf).has_value());
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x48}));
    }
}

namespace {

// One question put to the search for authentication-state objects, with @p skip as the numbers known to be
// held by something else in that DF: the search as it runs when nothing else is open.
pkcs15::SdoSearchOutcome authStateFor(pkcs15::PKCS15Card& card, std::span<const std::uint8_t> df, std::uint8_t authId,
                                      std::span<const std::uint8_t> skip, pkcs15::SdoSearchMemory& memory,
                                      const pkcs15::PKCS15Card::SearchClock& now = pkcs15::PKCS15Card::steadyNow)
{
    const std::vector<pkcs15::PKCS15Card::AuthStateQuestion> question = {{Bytes(df.begin(), df.end()), authId}};
    const Bytes held(skip.begin(), skip.end());
    pkcs15::PKCS15Card::CurrentDf current;
    return card.authStatesFor(
                   question, [&](std::span<const std::uint8_t>) { return held; }, memory, now, &current)
        .front();
}

} // namespace

TEST(Pkcs15SdoRead, ObjectOfADfThatDoesNotSelectIsNotRead)
{
    const Bytes noSuchDf = {0x0D, 0xF6};
    const Bytes halfAFid = {0x0D};
    for (const Bytes& df : {noSuchDf, halfAFid}) {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;

        EXPECT_FALSE(card.readPinObject(pinNamed(kSignaturePinRef), df).has_value());
        EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, df).has_value());
        // A DF that could not be entered was not searched: that is not "the DF holds none".
        const auto state = authStateFor(card, df, 0x29, {}, memory);
        EXPECT_EQ(state.kind, Kind::Unresolved);
        EXPECT_FALSE(state.object.has_value());
        EXPECT_EQ(getDataCount(rig.log()), 0u);
        // And nothing is remembered about it.
        EXPECT_TRUE(memory.authStates.empty());
    }
}

// ---------------------------------------------------------------------------
// The authentication-state object that defines an identifier.
// ---------------------------------------------------------------------------

TEST(Pkcs15SdoRead, AuthStateFoundAtItsOwnNumber)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    const auto state = authStateFor(card, kInSignatureDf, 0x29, {}, memory);

    EXPECT_EQ(fidsSelectedRightBeforeTheFirstQuery(rig.log()), (std::vector<std::uint16_t>{kMf, kSignatureDf}));
    EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x29}));
    for (const auto& cmd : rig.log()) {
        if (cmd.ins == 0xCB) {
            EXPECT_TRUE(isControlQuery(cmd));
        }
    }

    EXPECT_EQ(state.kind, Kind::Found);
    ASSERT_TRUE(state.object.has_value());
    EXPECT_EQ(state.object->type, 0x1043);
    EXPECT_EQ(state.object->authId, 0x29);
    EXPECT_EQ(state.object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x29}));
    EXPECT_EQ(state.object->df, kInSignatureDf);
    EXPECT_EQ(state.object->operation, 0x0C);
    EXPECT_EQ(state.object->crts, (std::vector<std::array<std::uint8_t, 4>>{
                                      {0xA4, 0x08, 0x00, 0x22}, {0xA4, 0x08, 0x00, 0x03}, {0xA4, 0x08, 0x00, 0x2C}}));

    const auto remembered = memory.authStates.find(StateKey{kInSignatureDf, 0x29});
    ASSERT_NE(remembered, memory.authStates.end());
    EXPECT_EQ(remembered->second.kind, Kind::Found);
    ASSERT_TRUE(remembered->second.object.has_value());
    expectSameObject(*remembered->second.object, *state.object);
}

TEST(Pkcs15SdoRead, AuthStateFoundInTheLowRange)
{
    {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;

        const auto state = authStateFor(card, kInSignatureDf, 0x2C, {}, memory);

        // Its own number first, then from 01 up: the object defining 2C carries the number 01.
        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x2C, 0x01}));
        EXPECT_EQ(state.kind, Kind::Found);
        ASSERT_TRUE(state.object.has_value());
        EXPECT_EQ(state.object->authId, 0x2C);
        EXPECT_EQ(state.object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x01}));
        EXPECT_EQ(state.object->crts, (std::vector<std::array<std::uint8_t, 4>>{{0xA4, 0x08, 0x00, 0x22}}));
    }
    {
        // The object defining 2A carries the number 02. The numbers the caller says are taken are not asked for.
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;
        const Bytes taken = {0x01, 0x12, 0x46};

        const auto state = authStateFor(card, kInSignatureDf, 0x2A, taken, memory);

        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x2A, 0x02}));
        ASSERT_TRUE(state.object.has_value());
        EXPECT_EQ(state.object->authId, 0x2A);
    }
    {
        // An object of the right type that defines another identifier is passed over.
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;

        const auto state = authStateFor(card, kInSignatureDf, 0x2A, {}, memory);

        EXPECT_EQ(queriedObjects(rig.log()), (Bytes{0x2A, 0x01, 0x02}));
        ASSERT_TRUE(state.object.has_value());
        EXPECT_EQ(state.object->sdoId, (std::array<std::uint8_t, 2>{0x00, 0x02}));
    }
}

TEST(Pkcs15SdoRead, AuthStateSearchIsBounded)
{
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    // Nothing in the root defines 13: object 13 there is a PIN, and the two states define other identifiers.
    const auto state = authStateFor(card, kInMf, 0x13, {}, memory);

    // Every number was asked: this, and only this, is "the DF holds none".
    EXPECT_EQ(state.kind, Kind::Absent);
    EXPECT_FALSE(state.object.has_value());
    // Its own number, then 01..1F without it: no number twice, none above 1F but its own.
    Bytes expected = {0x13};
    for (std::uint8_t orf = 0x01; orf <= 0x1F; ++orf) {
        if (orf != 0x13)
            expected.push_back(orf);
    }
    EXPECT_EQ(queriedObjects(rig.log()), expected);

    const auto remembered = memory.authStates.find(StateKey{kInMf, 0x13});
    ASSERT_NE(remembered, memory.authStates.end());
    EXPECT_EQ(remembered->second.kind, Kind::Absent);
    EXPECT_FALSE(remembered->second.object.has_value());

    // An identifier above the low range costs the full 32 and no more.
    SdoReaderRig other;
    showEveryNumberOfTheRoot(other.card);
    pkcs15::PKCS15Card otherCard(other.channel);
    pkcs15::SdoSearchMemory otherMemory;
    EXPECT_EQ(authStateFor(otherCard, kInMf, 0x2E, {}, otherMemory).kind, Kind::Absent);
    EXPECT_EQ(getDataCount(other.log()), 32u);
}

// A PIN grants an identifier; it does not define one. The user PIN sits at number 06 and grants 06.
TEST(Pkcs15SdoRead, PinGrantingTheIdentifierIsNotItsAuthenticationState)
{
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    const auto state = authStateFor(card, kInMf, 0x06, {}, memory);
    EXPECT_EQ(state.kind, Kind::Absent);
    EXPECT_FALSE(state.object.has_value());
    EXPECT_EQ(getDataCount(rig.log()), 31u);
}

// The shape the plugin works in: each entry point builds its own card object and brings the session's memory.
TEST(Pkcs15SdoRead, MemoryOutlivesTheCardObject)
{
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::SdoSearchMemory memory;
    pkcs15::SdoSearchOutcome found;
    {
        pkcs15::PKCS15Card first(rig.channel);
        found = authStateFor(first, kInSignatureDf, 0x29, {}, memory);
        ASSERT_EQ(found.kind, Kind::Found);
        ASSERT_TRUE(found.object.has_value());
        ASSERT_EQ(authStateFor(first, kInMf, 0x13, {}, memory).kind, Kind::Absent);
    }
    ASSERT_GT(getDataCount(rig.log()), 2u);
    rig.conn.clearHistory();

    pkcs15::SdoSearchMemory handedOver = memory; // by value, as it crosses the session's lock
    pkcs15::PKCS15Card second(rig.channel);
    const auto hit = authStateFor(second, kInSignatureDf, 0x29, {}, handedOver);
    const auto miss = authStateFor(second, kInMf, 0x13, {}, handedOver);

    EXPECT_TRUE(rig.log().empty()); // neither the hit nor the miss costs a command
    EXPECT_EQ(hit.kind, Kind::Found);
    ASSERT_TRUE(hit.object.has_value());
    expectSameObject(*hit.object, *found.object);
    EXPECT_EQ(miss.kind, Kind::Absent);
    EXPECT_FALSE(miss.object.has_value());
    EXPECT_EQ(handedOver.authStates.size(), 2u);

    // The same identifier in another DF is another question.
    EXPECT_EQ(authStateFor(second, kInApplicationDf, 0x29, {}, handedOver).kind, Kind::Absent);
    EXPECT_GT(getDataCount(rig.log()), 0u);
}

TEST(Pkcs15SdoRead, ReturnsAValueNotAView)
{
    static_assert(std::is_same_v<decltype(std::declval<pkcs15::PKCS15Card&>().authStatesFor(
                                     std::declval<std::span<const pkcs15::PKCS15Card::AuthStateQuestion>>(),
                                     std::declval<const pkcs15::PKCS15Card::HeldNumbers&>(),
                                     std::declval<pkcs15::SdoSearchMemory&>())),
                                 std::vector<pkcs15::SdoSearchOutcome>>);
    static_assert(std::is_same_v<decltype(pkcs15::SdoSearchOutcome::object), std::optional<pkcs15::SdoObject>>);

    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    const auto searched = authStateFor(card, kInSignatureDf, 0x29, {}, memory);
    const auto remembered = authStateFor(card, kInSignatureDf, 0x29, {}, memory);
    memory.authStates.clear();

    for (const auto* state : {&searched, &remembered}) {
        EXPECT_EQ(state->kind, Kind::Found);
        ASSERT_TRUE(state->object.has_value());
        EXPECT_EQ(state->object->type, 0x1043);
        EXPECT_EQ(state->object->authId, 0x29);
        EXPECT_EQ(state->object->df, kInSignatureDf);
        EXPECT_EQ(state->object->crts.size(), 3u);
    }
    expectSameObject(*searched.object, *remembered.object);
}

TEST(Pkcs15SdoRead, SearchStopsAtTheTimeBudget)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    // A clock that stands still until the card has answered the third query, then shows the whole budget later.
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] {
        return getDataCount(rig.log()) >= 3 ? start + kBudget : start;
    };

    const auto state = authStateFor(card, kInMf, 0x13, {}, memory, clock);

    // Three numbers of thirty-one were asked: whether the DF holds the object is not known.
    EXPECT_EQ(state.kind, Kind::Unresolved);
    EXPECT_FALSE(state.object.has_value());
    EXPECT_EQ(getDataCount(rig.log()), 3u);
    EXPECT_GE(memory.spent, kBudget);
    const auto cut = memory.authStates.find(StateKey{kInMf, 0x13});
    ASSERT_NE(cut, memory.authStates.end());
    EXPECT_EQ(cut->second.kind, Kind::Unresolved);
    EXPECT_FALSE(cut->second.object.has_value());

    // The budget is the session's: no later search begins, not even one a single query would settle. What it
    // would have found is not known either.
    rig.conn.clearHistory();
    const auto notBegun = authStateFor(card, kInSignatureDf, 0x29, {}, memory, clock);
    EXPECT_EQ(notBegun.kind, Kind::Unresolved);
    EXPECT_FALSE(notBegun.object.has_value());
    EXPECT_TRUE(rig.log().empty());
    // A search that never began has no outcome to remember.
    EXPECT_FALSE(memory.authStates.contains(StateKey{kInSignatureDf, 0x29}));

    // With time left the same question is settled by its first query.
    pkcs15::SdoSearchMemory fresh;
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x29, {}, fresh, clock).kind, Kind::Found);
}

// What the budget cut stays "not known" for as long as the memory lives: asked again it is neither searched
// again nor answered "none", also where the time spent did not travel with the entry.
TEST(Pkcs15SdoRead, CutSearchStaysUnresolved)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] {
        return getDataCount(rig.log()) >= 3 ? start + kBudget : start;
    };
    ASSERT_EQ(authStateFor(card, kInMf, 0x13, {}, memory, clock).kind, Kind::Unresolved);
    rig.conn.clearHistory();

    const auto again = authStateFor(card, kInMf, 0x13, {}, memory, clock);
    EXPECT_EQ(again.kind, Kind::Unresolved);
    EXPECT_FALSE(again.object.has_value());
    EXPECT_TRUE(rig.log().empty());

    // The entry alone, in a memory with all its time left, as a join of two copies may leave it.
    pkcs15::SdoSearchMemory joinedMemory;
    joinedMemory.authStates = memory.authStates;
    pkcs15::PKCS15Card later(rig.channel);
    const auto afterJoin = authStateFor(later, kInMf, 0x13, {}, joinedMemory);
    EXPECT_EQ(afterJoin.kind, Kind::Unresolved);
    EXPECT_TRUE(rig.log().empty());
    EXPECT_EQ(joinedMemory.authStates.at(StateKey{kInMf, 0x13}).kind, Kind::Unresolved);
}

// Time is added up across searches, and the search that crosses the budget is the last one.
TEST(Pkcs15SdoRead, BudgetIsSharedByTheSearchesOfOneMemory)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    // Every query takes 200 ms.
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 200ms * getDataCount(rig.log()); };

    // A search that finds its object at once leaves time for the next one.
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x29, {}, memory, clock).kind, Kind::Found);
    EXPECT_EQ(memory.spent, 200ms);

    // 31 queries would settle the second search; what is left of the budget cuts it at the nineteenth.
    rig.conn.clearHistory();
    const std::chrono::steady_clock::time_point next{2h};
    const pkcs15::PKCS15Card::SearchClock nextClock = [&] { return next + 200ms * getDataCount(rig.log()); };
    EXPECT_EQ(authStateFor(card, kInMf, 0x13, {}, memory, nextClock).kind, Kind::Unresolved);
    ASSERT_EQ(kBudget, 4000ms) << "the numbers below are for this budget";
    EXPECT_EQ(getDataCount(rig.log()), 19u);
    EXPECT_EQ(memory.spent, kBudget);
    EXPECT_EQ(memory.authStates.at(StateKey{kInMf, 0x13}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x29}).kind, Kind::Found);

    // A found object is returned even when its query was the one that used the budget up.
    pkcs15::SdoSearchMemory nearlySpent;
    nearlySpent.spent = kBudget - 50ms;
    rig.conn.clearHistory();
    const std::chrono::steady_clock::time_point again{3h};
    const pkcs15::PKCS15Card::SearchClock second = [&] { return again + 100ms * getDataCount(rig.log()); };
    const auto found = authStateFor(card, kInSignatureDf, 0x29, {}, nearlySpent, second);
    EXPECT_EQ(found.kind, Kind::Found);
    EXPECT_TRUE(found.object.has_value());
    EXPECT_EQ(nearlySpent.spent, kBudget + 50ms);

    // The last number of an exhaustive search answered as the budget runs out: every number was asked, so it
    // is "none", not "not known".
    pkcs15::SdoSearchMemory justEnough;
    rig.conn.clearHistory();
    const std::chrono::steady_clock::time_point last{4h};
    const pkcs15::PKCS15Card::SearchClock lastClock = [&] {
        return getDataCount(rig.log()) >= 31 ? last + kBudget : last;
    };
    EXPECT_EQ(authStateFor(card, kInMf, 0x13, {}, justEnough, lastClock).kind, Kind::Absent);
    EXPECT_EQ(getDataCount(rig.log()), 31u);
}

// An exchange that fails has taken its time too, and leaves no outcome behind.
TEST(Pkcs15SdoRead, FailedExchangeIsChargedAndRecordsNothing)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    rig.answerInstead = [&rig](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (cmd.ins == 0xCB && getDataCount(rig.log()) == 3)
            throw std::runtime_error("the reader stopped answering");
        return std::nullopt;
    };
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    // Every query takes 100 ms, the one that gets no answer as well.
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 100ms * getDataCount(rig.log()); };

    EXPECT_THROW(static_cast<void>(authStateFor(card, kInMf, 0x13, {}, memory, clock)), std::runtime_error);

    EXPECT_EQ(getDataCount(rig.log()), 3u);
    EXPECT_EQ(memory.spent, 300ms);
    EXPECT_TRUE(memory.authStates.empty());
}

// An identifier no object number can carry is not searched for, and nothing is said about it.
TEST(Pkcs15SdoRead, IdentifierThatNamesNoObjectIsNotSearched)
{
    for (const std::uint8_t authId : {0x00, 0x80, 0xFF}) {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;

        const auto state = authStateFor(card, kInSignatureDf, authId, {}, memory);
        EXPECT_EQ(state.kind, Kind::Unresolved);
        EXPECT_FALSE(state.object.has_value());
        EXPECT_TRUE(rig.log().empty());
        EXPECT_TRUE(memory.authStates.empty());
    }
}

// ===========================================================================
// Behind the plugin.
// ===========================================================================

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::TestSupport::commandsOtherThanReads;
using LibreSCRS::TestSupport::FakeCardRig;
using LibreSCRS::TestSupport::LifecycleCard;
using LibreSCRS::TestSupport::underSecureMessaging;

using LibreSCRS::TestSupport::answerInstead;
using LibreSCRS::TestSupport::authenticationKey;
using LibreSCRS::TestSupport::entryOf;
using LibreSCRS::TestSupport::kActivationCondition;
using LibreSCRS::TestSupport::keyOf;
using LibreSCRS::TestSupport::kSignaturePinId;
using LibreSCRS::TestSupport::kSignaturePinValue;
using LibreSCRS::TestSupport::kUnblockingPinId;
using LibreSCRS::TestSupport::kUserPinId;
using LibreSCRS::TestSupport::LoadedPlugin;
using LibreSCRS::TestSupport::measuredCardWithKeys;
using LibreSCRS::TestSupport::measuredCardWithKeysOutOfTransport;
using LibreSCRS::TestSupport::measuredRig;
using LibreSCRS::TestSupport::publicKeyOf;
using LibreSCRS::TestSupport::SdoRig;
using LibreSCRS::TestSupport::signatureKey;

using Secret = LibreSCRS::Secure::String;

// The id the PIN list publishes the measured card's access number under.
const PinId kCanId{0x02, PinScope::Global, {}};

// The object numbers the measured card holds those PINs under.
constexpr std::uint8_t kCanObject = 0x02;
constexpr std::uint8_t kUserPinObject = 0x06;
constexpr std::uint8_t kSignaturePinObject = 0x12;
constexpr std::uint8_t kUnblockingPinObject = 0x13;

// One GET DATA of a log: the DF that was current, which of the two queries it was, and the object it named.
struct ObjectQuery
{
    std::uint16_t df = 0;
    bool usage = false;
    std::uint8_t object = 0;

    [[nodiscard]] bool operator==(const ObjectQuery&) const = default;
};

std::ostream& operator<<(std::ostream& out, const ObjectQuery& q)
{
    const auto flags = out.flags();
    out << std::hex << std::uppercase << "{df " << q.df << (q.usage ? " usage " : " control ")
        << static_cast<unsigned>(q.object) << "}";
    out.flags(flags);
    return out;
}

// The GET DATA commands of @p log from @p mark on, each with the DF the SELECTs before it had made current:
// SELECT by AID enters the application, SELECT by file identifier of a DF enters that DF.
std::vector<ObjectQuery> objectQueries(const Log& log, std::size_t mark = 0)
{
    std::vector<ObjectQuery> out;
    std::uint16_t df = kMf;
    for (std::size_t i = 0; i < log.size(); ++i) {
        const auto& cmd = log[i];
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) {
            df = kApplicationDf;
        } else if (cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data.size() == 2) {
            const auto fid = static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]);
            if (fid == kMf || fid == kApplicationDf || fid == kSignatureDf)
                df = fid;
        } else if (cmd.ins == 0xCB && i >= mark) {
            EXPECT_TRUE(isControlQuery(cmd) || isUsageQuery(cmd)) << "a GET DATA that is neither of the two queries";
            out.push_back({df, isUsageQuery(cmd), cmd.data.size() > 6 ? cmd.data[6] : std::uint8_t{0xFF}});
        }
    }
    return out;
}

std::size_t countOf(const std::vector<ObjectQuery>& queries, const ObjectQuery& which)
{
    return static_cast<std::size_t>(std::count(queries.begin(), queries.end(), which));
}

// What reading the three PIN objects of the measured card sends, in the directory's order: the control part and
// the usage part of each, in the DF it lives in. The card access number is not among them.
std::vector<ObjectQuery> pinObjectReads()
{
    return {{kMf, false, kUserPinObject},
            {kMf, true, kUserPinObject},
            {kSignatureDf, false, kSignaturePinObject},
            {kSignatureDf, true, kSignaturePinObject},
            {kMf, false, kUnblockingPinObject},
            {kMf, true, kUnblockingPinObject}};
}

// What a listing of the measured card reads of its own objects every time: the PINs, then the control part of
// each key the private key directory names, in the DF the key lives in.
std::vector<ObjectQuery> listingReads()
{
    auto reads = pinObjectReads();
    reads.push_back({kSignatureDf, false, 0x46});
    reads.push_back({kApplicationDf, false, 0x47});
    return reads;
}

// The measured card with its signature key active. A deactivated key adds a question of its own to a
// listing's search -- what activates it -- and with it a pass through the signature DF; the tests that are
// about the PINs' questions alone list this card.
ScriptedSdoCard measuredCardWithActiveKey()
{
    auto card = measuredShapeBCard();
    card.setKeyLcs(0x05);
    return card;
}

// The search for an authentication state the signature PIN's conditions name: its first query.
const ObjectQuery kSearchInSignatureDf{kSignatureDf, false, 0x29};

bool sameCommand(const APDUCommand& a, const APDUCommand& b)
{
    return a.cla == b.cla && a.ins == b.ins && a.p1 == b.p1 && a.p2 == b.p2 && a.data == b.data && a.hasLe == b.hasLe;
}

void expectSameCommands(const Log& actual, const Log& expected)
{
    ASSERT_EQ(actual.size(), expected.size());
    for (std::size_t i = 0; i < actual.size(); ++i)
        EXPECT_TRUE(sameCommand(actual[i], expected[i])) << "command " << i << " differs";
}

void expectSameEntry(const PinStatusEntry& actual, const PinStatusEntry& expected)
{
    EXPECT_EQ(actual.id, expected.id);
    EXPECT_EQ(actual.unblockedBy, expected.unblockedBy);
    EXPECT_EQ(actual.protects, expected.protects);
    EXPECT_EQ(actual.label, expected.label);
    EXPECT_EQ(actual.retriesLeft, expected.retriesLeft);
    EXPECT_EQ(actual.minLength, expected.minLength);
    EXPECT_EQ(actual.maxLength, expected.maxLength);
    EXPECT_EQ(actual.canChange, expected.canChange);
    EXPECT_EQ(actual.unblockable, expected.unblockable);
    EXPECT_EQ(actual.blockedGuidance, expected.blockedGuidance);
    EXPECT_EQ(actual.kind, expected.kind);
    EXPECT_EQ(actual.state, expected.state);
    EXPECT_EQ(actual.retriesMax, expected.retriesMax);
    EXPECT_EQ(actual.usesLeft, expected.usesLeft);
    EXPECT_EQ(actual.usesMax, expected.usesMax);
    EXPECT_EQ(actual.unblocksLeft, expected.unblocksLeft);
    EXPECT_EQ(actual.unblockStyle, expected.unblockStyle);
    EXPECT_EQ(actual.activatable, expected.activatable);
    EXPECT_EQ(actual.recovery, expected.recovery);
    EXPECT_EQ(actual.probeSafe, expected.probeSafe);
    EXPECT_TRUE(actual == expected) << "a field this comparison does not list differs";
}

void expectSameEntries(const std::vector<PinStatusEntry>& actual, const std::vector<PinStatusEntry>& expected)
{
    ASSERT_EQ(actual.size(), expected.size());
    for (std::size_t i = 0; i < actual.size(); ++i)
        expectSameEntry(actual[i], expected[i]);
}

// ---------------------------------------------------------------------------
// A card of another platform under a label.
// ---------------------------------------------------------------------------

// The transport card of the first applet suite's tests, holding one key its signature PIN protects, and without
// GET DATA at all (6D00) until a test gives it objects to answer with. It takes any value presented to it and
// signs with the one signature its key made.
struct OtherPlatformCard : LifecycleCard
{
    bool answersGetData = false;

protected:
    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0xCB && !answersGetData)
            return std::nullopt;
        if (cmd.ins == 0x20 && !cmd.data.empty()) // VERIFY with a value
            return APDUResponse{{}, 0x90, 0x00};
        if (cmd.ins == 0x22) // MSE SET
            return APDUResponse{{}, 0x90, 0x00};
        if (cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A) { // COMPUTE DIGITAL SIGNATURE
            const auto& signature = LibreSCRS::test::fixtures::kEcSignature;
            return APDUResponse{{signature.begin(), signature.end()}, 0x90, 0x00};
        }
        return LifecycleCard::answer(cmd);
    }
};

using LabelRig = FakeCardRig<OtherPlatformCard>;

// The id the PIN list publishes that card's one PIN under, and values made up for it.
const PinId kLabelCardPin{0x92, PinScope::Df, {0x0D, 0xF5}};
const PinId kNoSuchPin{0x93, PinScope::Global, {}};
const Secret kValue{"1111"};
const Secret kOtherValue{"2222"};
const Secret kUnblockingValue{"11111111"};

LibreSCRS::Plugin::CanonicalPublicKey labelCardKey()
{
    return publicKeyOf(LibreSCRS::test::fixtures::kEcCertificate);
}

LabelRig labelOnlyCard(const std::string& readerName, const std::string& label)
{
    using namespace LibreSCRS::TestSupport;
    constexpr std::uint16_t privateKeys = 0x4400, publicKeys = 0x4401, certificates = 0x4404;
    constexpr std::uint16_t publicKeyFid = 0x440D, certificateFid = 0x4410;
    const auto& certificate = LibreSCRS::test::fixtures::kEcCertificate;
    const auto directory = [](std::uint8_t tag, std::uint16_t fid) {
        return derTlv(tag, derTlv(0x30, derTlv(0x04, {static_cast<std::uint8_t>(fid >> 8),
                                                      static_cast<std::uint8_t>(fid & 0xFF)})));
    };
    auto rig = makeRig<OtherPlatformCard>(
        readerName,
        {{0x5031, joined({directory(0xA0, privateKeys), directory(0xA1, publicKeys), directory(0xA4, certificates),
                          odfPointingAtAodf()})},
         {0x5032, tokenInfoWithLabel(label)},
         {0x4408, transportSignPinAodf()},
         {privateKeys, ecPrivateKeyRecordWithUsage(0x01, 0x48, {0x92}, 0x0DF5, true, kKeyUsageNonRepudiationOnly)},
         {publicKeys, publicKeyRecord({0x01}, 0x48, PublicKeyAtPath{{0x3F, 0x00, 0x44, 0x0D}})},
         {certificates, certificateRecord(0x01, certificateFid)},
         {publicKeyFid, publicKeyFile(labelCardKey().spki)},
         {certificateFid, {certificate.begin(), certificate.end()}}});
    rig.card->acceptedChangeRefP1 = 0x00;
    return rig;
}

// The two cards every test of the unconfirmed marker compares: the same card under the label that is a marker
// and under one that is none.
struct LabelPair
{
    LabelRig generic;
    LabelRig unmarked;
};

LabelPair labelPair(const std::string& test)
{
    return {labelOnlyCard("Generic Label Reader (" + test + ")", "PKCS15 eID"),
            labelOnlyCard("No Marker Reader (" + test + ")", "PKI Token")};
}

// Whatever the card with the marker's label was asked beyond reads is what the card without it was asked.
void expectNothingNew(const LabelPair& cards, std::size_t genericMark = 0, std::size_t unmarkedMark = 0)
{
    const auto generic = commandsOtherThanReads(cards.generic.card->log, genericMark);
    const auto unmarked = commandsOtherThanReads(cards.unmarked.card->log, unmarkedMark);
    expectSameCommands(generic, unmarked);
    for (const auto& cmd : generic) {
        EXPECT_FALSE(cmd.ins == 0x44) << "an activation reached the card";
        EXPECT_FALSE(cmd.ins == 0x2C) << "a RESET RETRY COUNTER reached the card";
    }
}

} // namespace

// ---------------------------------------------------------------------------
// The marker's label on a card that does not confirm it: every entry point
// does what it does for the same card under another label.
// ---------------------------------------------------------------------------

TEST(Pkcs15UnconfirmedMarker, GetPinListGetsNoFamilyRow)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("list");

    const auto generic = host.plugin->getPINList(*cards.generic.session);
    const auto unmarked = host.plugin->getPINList(*cards.unmarked.session);

    ASSERT_EQ(generic.size(), 1u);
    expectSameEntries(generic, unmarked);
    expectNothingNew(cards);
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
    // The confirmation was tried, once, and that is all the label brought: the control part of the one PIN the
    // directory names that is no card access number, asked for in the DF it lives in.
    const ObjectQuery confirmation{kSignatureDf, false, 0x12};
    EXPECT_EQ(objectQueries(cards.generic.card->log), std::vector<ObjectQuery>{confirmation});
    EXPECT_EQ(getDataCount(cards.unmarked.card->log), 0u);

    // The second listing is no different: a confirmation that failed leaves nothing behind but another try.
    expectSameEntries(host.plugin->getPINList(*cards.generic.session), unmarked);
    EXPECT_EQ(objectQueries(cards.generic.card->log), (std::vector<ObjectQuery>{confirmation, confirmation}));
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
}

TEST(Pkcs15UnconfirmedMarker, ChangePinSendsNothingNew)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("change");

    const auto generic = host.plugin->changePIN(*cards.generic.session, kLabelCardPin, kValue, kOtherValue);
    const auto unmarked = host.plugin->changePIN(*cards.unmarked.session, kLabelCardPin, kValue, kOtherValue);

    EXPECT_EQ(generic.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(generic.outcome, unmarked.outcome);
    EXPECT_EQ(generic.retriesLeft, unmarked.retriesLeft);
    EXPECT_EQ(generic.blocked, unmarked.blocked);
    expectNothingNew(cards);
    // The one command: the old value and the new one together, no VERIFY before it.
    const auto sent = commandsOtherThanReads(cards.generic.card->log, 0);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].ins, 0x24);
    EXPECT_EQ(sent[0].p1, 0x00);
}

TEST(Pkcs15UnconfirmedMarker, UnblockPinSendsNothingNew)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("unblock");

    const auto generic =
        host.plugin->unblockPIN(*cards.generic.session, kLabelCardPin, kNoSuchPin, kUnblockingValue, kOtherValue);
    const auto unmarked =
        host.plugin->unblockPIN(*cards.unmarked.session, kLabelCardPin, kNoSuchPin, kUnblockingValue, kOtherValue);

    EXPECT_EQ(generic.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(generic.outcome, unmarked.outcome);
    expectNothingNew(cards);
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
}

TEST(Pkcs15UnconfirmedMarker, ActivateTransportPinSendsNothingNew)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("transport");

    const auto generic = host.plugin->activateTransportPin(*cards.generic.session, kLabelCardPin, kValue, kOtherValue);
    const auto unmarked =
        host.plugin->activateTransportPin(*cards.unmarked.session, kLabelCardPin, kValue, kOtherValue);

    EXPECT_EQ(generic.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(generic.outcome, unmarked.outcome);
    expectNothingNew(cards);
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
}

TEST(Pkcs15UnconfirmedMarker, ActivateSigningKeySendsNothingNew)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("key");
    const KeyId key = labelCardKey().id;

    const auto generic = host.plugin->activateSigningKey(*cards.generic.session, key, kValue);
    const auto unmarked = host.plugin->activateSigningKey(*cards.unmarked.session, key, kValue);

    EXPECT_EQ(generic.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(generic.outcome, unmarked.outcome);
    expectNothingNew(cards);
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
}

TEST(Pkcs15UnconfirmedMarker, ReadKeysGetsNoFamilyRow)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("keys");

    const auto generic = host.plugin->readKeys(*cards.generic.session);
    const auto unmarked = host.plugin->readKeys(*cards.unmarked.session);

    ASSERT_EQ(generic.size(), 1u);
    ASSERT_EQ(unmarked.size(), 1u);
    EXPECT_EQ(generic[0].id, labelCardKey().id);
    EXPECT_EQ(generic[0].activatable, unmarked[0].activatable);
    EXPECT_EQ(generic[0].activationPending, unmarked[0].activationPending);
    EXPECT_EQ(generic[0].activationGuidance, unmarked[0].activationGuidance);
    EXPECT_TRUE(generic[0] == unmarked[0]) << "a field this comparison does not list differs";
    expectNothingNew(cards);
    EXPECT_TRUE(commandsOtherThanReads(cards.generic.card->log, 0).empty());
}

TEST(Pkcs15UnconfirmedMarker, SignSendsNothingNew)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("sign");
    const KeyId key = labelCardKey().id;
    const std::vector<std::uint8_t> digest(48, 0xA5); // what the test key's signature was made over

    const auto signWith = [&](LabelRig& rig) {
        EXPECT_TRUE(host.plugin->depositPin(*rig.session, kLabelCardPin, kValue));
        return host.plugin->sign(*rig.session, key, digest, LibreSCRS::Plugin::SignMechanism::ECDSA_SHA384);
    };
    const auto generic = signWith(cards.generic);
    const auto unmarked = signWith(cards.unmarked);

    EXPECT_EQ(generic.outcome, LibreSCRS::Plugin::SignResultOutcome::Ok);
    EXPECT_EQ(generic.outcome, unmarked.outcome);
    EXPECT_EQ(generic.signature, unmarked.signature);
    expectNothingNew(cards);
    EXPECT_FALSE(commandsOtherThanReads(cards.generic.card->log, 0).empty()) << "the signature reached no card";
}

TEST(Pkcs15UnconfirmedMarker, DecipherIsNotImplementedAndSendsNothing)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto cards = labelPair("decipher");
    const KeyId key = labelCardKey().id;
    const std::vector<std::uint8_t> ciphertext(256, 0x5C);

    for (LabelRig* rig : {&cards.generic, &cards.unmarked}) {
        // The session knows its keys already, so the call has a key it could run with.
        ASSERT_EQ(host.plugin->readKeys(*rig->session).size(), 1u);
        const std::size_t mark = rig->card->log.size();

        const auto result =
            host.plugin->decipher(*rig->session, key, ciphertext, LibreSCRS::Plugin::DecipherMechanism::RSA_PKCS1_V15);

        EXPECT_EQ(result.outcome, LibreSCRS::Plugin::DecipherResultOutcome::NotImplemented);
        EXPECT_TRUE(result.plaintext.empty());
        EXPECT_EQ(rig->card->log.size(), mark) << "a command reached the card";
    }
}

// A confirmation that failed is tried again by the next call: the card may simply not have answered that time.
TEST(Pkcs15UnconfirmedMarker, ConfirmationIsRetriedNotRemembered)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = labelOnlyCard("Generic Label Reader (retried)", "PKCS15 eID");

    const auto before = host.plugin->getPINList(*rig.session);
    ASSERT_EQ(before.size(), 1u);
    EXPECT_EQ(before[0].kind, PinKind::UserPin);
    EXPECT_FALSE(before[0].retriesMax.has_value());

    // From now on the card shows the PIN's object: the control part of a PIN, under the number asked for.
    const Bytes control =
        derTlv(0x62, joined({derTlv(0x82, {0x10, 0x41, 0x22}), derTlv(0x83, {0x00, 0x12}),
                             derTlv(0x86, {0x00, 0x2C, 0x29, 0x00}), derTlv(0x9A, {0x03}), derTlv(0x9B, {0x03})}));
    Bytes object = {0xBF, 0x80, 0x12, static_cast<std::uint8_t>(control.size())};
    object.insert(object.end(), control.begin(), control.end());
    rig.card->docpByOrf[0x12] = derTlv(0x70, object);
    rig.card->answersGetData = true;

    const auto after = host.plugin->getPINList(*rig.session);

    // The family row is there: the PIN of the signature DF is a signature PIN, with the row's tries.
    ASSERT_EQ(after.size(), 1u);
    EXPECT_EQ(after[0].kind, PinKind::SignPin);
    EXPECT_EQ(after[0].retriesMax, 3);
    EXPECT_EQ(after[0].retriesLeft, 3);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// ---------------------------------------------------------------------------
// The measured card: the family row is confirmed, and the PIN list is what
// the card's own objects say.
// ---------------------------------------------------------------------------

TEST(Pkcs15CardState, MeasuredCardResolvesItsFamily)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (family)");

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);

    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->kind, PinKind::SignPin);
    EXPECT_EQ(sign->state, PinState::Transport);
    EXPECT_EQ(sign->retriesLeft, 3);
    EXPECT_EQ(sign->retriesMax, 3);
    EXPECT_EQ(sign->unblocksLeft, 20);
    EXPECT_FALSE(sign->usesLeft.has_value());
    EXPECT_FALSE(sign->usesMax.has_value());
    EXPECT_TRUE(sign->activatable);
    EXPECT_TRUE(sign->canChange);
    EXPECT_EQ(sign->minLength, 6u);
    EXPECT_EQ(sign->maxLength, 6u);
    // The card says the unblocking code resets its tries, and nothing more: the offer is published with the
    // PIN that unblocks, and with it recovery by the holder.
    EXPECT_TRUE(sign->unblockable);
    EXPECT_EQ(sign->unblockedBy, kUnblockingPinId);
    EXPECT_EQ(sign->unblockStyle, LibreSCRS::Plugin::UnblockStyle::ResetOnly);
    EXPECT_EQ(sign->recovery, PinRecovery::HolderViaPuk);

    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->kind, PinKind::UserPin);
    EXPECT_EQ(user->state, PinState::Operational);
    EXPECT_EQ(user->retriesLeft, 3);
    EXPECT_EQ(user->retriesMax, 3);
    EXPECT_TRUE(user->canChange);
    EXPECT_FALSE(user->activatable);
    // Its condition the card does not define; the directory names the unblocking code, and both of its conditions
    // are the same one.
    EXPECT_TRUE(user->unblockable);
    EXPECT_EQ(user->unblockedBy, kUnblockingPinId);
    EXPECT_EQ(user->unblockStyle, LibreSCRS::Plugin::UnblockStyle::UnblockAndChange);
    EXPECT_EQ(user->recovery, PinRecovery::HolderViaPuk);
    EXPECT_EQ(user->minLength, 6u);
    EXPECT_EQ(user->maxLength, 6u);

    const auto* puk = entryOf(entries, kUnblockingPinId);
    ASSERT_NE(puk, nullptr);
    EXPECT_EQ(puk->kind, PinKind::Puk);
    EXPECT_EQ(puk->state, PinState::Operational);
    EXPECT_EQ(puk->retriesLeft, 5);
    EXPECT_EQ(puk->retriesMax, 5);
    EXPECT_EQ(puk->usesLeft, 30);
    EXPECT_EQ(puk->usesMax, 30);
    EXPECT_FALSE(puk->canChange);
    EXPECT_FALSE(puk->unblockable);
    EXPECT_EQ(puk->recovery, PinRecovery::IssuerProcess);
    EXPECT_TRUE(puk->blockedGuidance.has_value());

    // The card access number gets nothing from the card: no counter, no offer, and -- because the card is the
    // one that is asked on this row and was not asked about it -- no state either.
    const auto* can = entryOf(entries, kCanId);
    ASSERT_NE(can, nullptr);
    EXPECT_EQ(can->kind, PinKind::Can);
    EXPECT_EQ(can->state, PinState::Unknown);
    EXPECT_FALSE(can->retriesLeft.has_value());
    EXPECT_FALSE(can->retriesMax.has_value());
    EXPECT_FALSE(can->usesLeft.has_value());
    EXPECT_FALSE(can->usesMax.has_value());
    EXPECT_FALSE(can->unblocksLeft.has_value());
    EXPECT_FALSE(can->canChange);
    EXPECT_FALSE(can->unblockable);
    EXPECT_FALSE(can->activatable);

    // The gate of the state query through the generic command stays shut on this row.
    for (const auto& entry : entries)
        EXPECT_FALSE(entry.probeSafe) << entry.label;
}

// The signature PIN of the measured card is unblocked by the unblocking code, which resets its tries and sets
// no value: the card grants that code the reset and not the change.
TEST(Pkcs15CardState, MeasuredCardOffersUnblock)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (unblock offer)");

    const auto entries = host.plugin->getPINList(*rig.session);

    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_TRUE(sign->unblockable);
    ASSERT_TRUE(sign->unblockedBy.has_value());
    EXPECT_EQ(*sign->unblockedBy, (PinId{0x93, PinScope::Global, {}}));
    EXPECT_EQ(sign->unblockStyle, LibreSCRS::Plugin::UnblockStyle::ResetOnly);
    EXPECT_EQ(sign->recovery, PinRecovery::HolderViaPuk);
    // The PIN it names is one the list publishes. Only the user PIN gets an offer besides.
    EXPECT_NE(entryOf(entries, *sign->unblockedBy), nullptr);
    for (const auto& entry : entries) {
        if (entry.id == kSignaturePinId || entry.id == kUserPinId)
            continue;
        EXPECT_FALSE(entry.unblockable) << entry.label;
        EXPECT_FALSE(entry.unblockedBy.has_value()) << entry.label;
    }
    // Saying so presented no PIN.
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// The counters come from the objects: listing presents no PIN, not even without a value.
TEST(Pkcs15CardState, ListingSendsNoVerify)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (no verify)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_GT(getDataCount(rig.card->log), 0u);
}

// Under secure messaging the marker confirms nothing and nothing new is sent: the card is listed as the same
// card under a label that is no marker.
TEST(Pkcs15CardState, GenericLabelUnderSecureMessagingGetsNoFamilyRow)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    // A label of the same length, so that reading the two profiles is the same commands too.
    auto unmarkedState = measuredShapeBCard();
    unmarkedState.files[0x5032] = LibreSCRS::TestSupport::tokenInfoWithLabel("Other card");
    auto generic = underSecureMessaging(measuredRig("Measured Reader (secure messaging)"), *host.plugin);
    auto unmarked =
        underSecureMessaging(measuredRig("Unmarked Reader (secure messaging)", unmarkedState), *host.plugin);

    const auto genericEntries = host.plugin->getPINList(*generic.session);
    const auto unmarkedEntries = host.plugin->getPINList(*unmarked.session);

    ASSERT_EQ(genericEntries.size(), 4u);
    expectSameEntries(genericEntries, unmarkedEntries);
    EXPECT_EQ(getDataCount(generic.card->log), 0u);
    expectSameCommands(commandsOtherThanReads(generic.card->log, 0), commandsOtherThanReads(unmarked.card->log, 0));
    // Not one command more, reads included.
    expectSameCommands(generic.card->log, unmarked.card->log);
}

// A PIN whose object the card does not show keeps the change the family offers; nothing else is said of it.
TEST(Pkcs15CardState, UnreadPinKeepsTheChangeOffer)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredShapeBCard();
    state.closeObject(kMf, kUserPinObject);
    auto rig = measuredRig("Measured Reader (closed object)", state);

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->state, PinState::Unknown);
    EXPECT_TRUE(user->canChange);
    EXPECT_FALSE(user->unblockable);
    EXPECT_FALSE(user->retriesLeft.has_value());
    // The others were read: the row was confirmed by the next PIN.
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->state, PinState::Transport);
    EXPECT_EQ(sign->retriesLeft, 3);
    const auto* puk = entryOf(entries, kUnblockingPinId);
    ASSERT_NE(puk, nullptr);
    EXPECT_EQ(puk->state, PinState::Operational);
    EXPECT_EQ(puk->usesLeft, 30);
}

// The longest value an entry offers is never longer than the card stores for that PIN: a longer one is refused
// before it is presented, so a host is not offered a length it would be refused for.
TEST(Pkcs15CardState, ListedMaximumLengthIsNeverAboveTheStoredLength)
{
    // The directory's own maximum, for a PIN whose object the card does not show: ten, stored in six.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredShapeBCard();
        state.closeObject(kMf, kUserPinObject);
        auto rig = measuredRig("Measured Reader (closed object, lengths)", state);

        const auto entries = host.plugin->getPINList(*rig.session);

        const auto* user = entryOf(entries, kUserPinId);
        ASSERT_NE(user, nullptr);
        EXPECT_EQ(user->minLength, 6u);
        EXPECT_EQ(user->maxLength, 6u);
    }
    // The card's own maximum, where it is above what the directory says is stored: eight, stored in six.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredShapeBCard();
        state.pin(kUserPinRef).maxLength = 8;
        auto rig = measuredRig("Measured Reader (long card maximum)", state);

        const auto entries = host.plugin->getPINList(*rig.session);

        const auto* user = entryOf(entries, kUserPinId);
        ASSERT_NE(user, nullptr);
        EXPECT_EQ(user->maxLength, 6u);
        // A PIN stored as long as its maximum keeps it.
        const auto* puk = entryOf(entries, kUnblockingPinId);
        ASSERT_NE(puk, nullptr);
        EXPECT_EQ(puk->maxLength, 10u);
    }
}

// Where neither the card nor the directory gives a longest value, the stored length is the longest: a longer one
// is refused before it is presented, so the entry says so instead of leaving the limit open.
TEST(Pkcs15CardState, StoredLengthIsTheMaximumWhereNoneIsGiven)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    // The user PIN's record as measured, without the optional longest length: shortest 6, stored 6.
    const Bytes label = {'U', 's', 'e', 'r', ' ', 'P', 'I', 'N'};
    const Bytes userRecord =
        derTlv(0x30, joined({derTlv(0x30, joined({derTlv(0x0C, label), derTlv(0x04, {0x03})})),
                             derTlv(0x30, derTlv(0x04, {0x06})),
                             derTlv(0xA1, derTlv(0x30, joined({{0x03, 0x02, 0x00, 0x08},
                                                               {0x0A, 0x01, 0x01},
                                                               {0x02, 0x01, 0x06},
                                                               {0x02, 0x01, 0x06},
                                                               {0x80, 0x01, 0x86},
                                                               derTlv(0x30, derTlv(0x04, inRoot))})))}));
    auto state = measuredShapeBCard();
    state.files[0x4408] = joined(
        {LibreSCRS::TestSupport::pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
         userRecord,
         LibreSCRS::TestSupport::pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, inSignatureDf, {0x03},
                                                        {6, 6, 10}),
         LibreSCRS::TestSupport::pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, inRoot, {}, {10, 10, 10})});
    // The card does not show the PIN's object either, so it gives no length of its own.
    state.closeObject(kMf, kUserPinObject);
    auto rig = measuredRig("Measured Reader (no maximum anywhere)", state);

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->minLength, 6u);
    EXPECT_EQ(user->maxLength, 6u);
}

// A PIN whose control part was read and whose usage part was not: its counters are the card's, its mode is not
// known, so neither is its state.
TEST(Pkcs15CardState, ControlWithoutUsageKeepsCountersOnly)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (no usage part)");
    answerInstead(rig, [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isUsageQuery(cmd) && cmd.data[6] == kUnblockingPinObject)
            return APDUResponse{{}, 0x69, 0x82};
        return std::nullopt;
    });

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);
    const auto* puk = entryOf(entries, kUnblockingPinId);
    ASSERT_NE(puk, nullptr);
    EXPECT_EQ(puk->state, PinState::Unknown);
    EXPECT_EQ(puk->retriesLeft, 5);
    EXPECT_EQ(puk->retriesMax, 5);
    EXPECT_EQ(puk->usesLeft, 30);
    EXPECT_EQ(puk->usesMax, 30);
    EXPECT_EQ(puk->unblocksLeft, 5);
    EXPECT_EQ(puk->recovery, PinRecovery::Unknown);
    EXPECT_FALSE(puk->unblockable);
    // Its lengths are the directory's: the card's were in the part that was not read.
    EXPECT_EQ(puk->minLength, 10u);
    EXPECT_EQ(puk->maxLength, 10u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// A PIN whose query the card answers with another PIN's object, a valid one that reads "no tries left": none of
// it is taken. No counter is published, the PIN is not blocked, and nothing else is tried to learn more.
TEST(Pkcs15CardState, UnreadPinHasNoCounters)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (another object)", measuredCardWithActiveKey());
    const Bytes control =
        derTlv(0x62, joined({derTlv(0x82, {0x10, 0x41, 0x06}), derTlv(0x83, {0x00, 0x07}),
                             derTlv(0x86, {0x00, 0x13, 0x13, 0x00}), derTlv(0x9A, {0x03}), derTlv(0x9B, {0x00})}));
    Bytes object = {0xBF, 0x80, kUserPinObject, static_cast<std::uint8_t>(control.size())};
    object.insert(object.end(), control.begin(), control.end());
    const Bytes anotherObject = derTlv(0x70, object);
    answerInstead(rig, [anotherObject](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isControlQuery(cmd) && cmd.data[6] == kUserPinObject)
            return APDUResponse{anotherObject, 0x90, 0x00};
        return std::nullopt;
    });

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->state, PinState::Unknown);
    EXPECT_FALSE(user->retriesLeft.has_value());
    EXPECT_FALSE(user->usesLeft.has_value());
    EXPECT_FALSE(user->usesMax.has_value());
    EXPECT_FALSE(user->unblocksLeft.has_value());
    EXPECT_EQ(user->retriesMax, 3) << "the family row's, not the card's";

    // Every query for that PIN is the same one, in the same DF: the confirmation and the listing each ask
    // for themselves, and nobody asks in another DF, under another number or for another part.
    const auto queries = objectQueries(rig.card->log);
    const ObjectQuery theOne{kMf, false, kUserPinObject};
    EXPECT_GE(countOf(queries, theOne), 2u);
    for (const auto& q : queries) {
        if (q.object == kUserPinObject) {
            EXPECT_EQ(q, theOne);
        }
    }
    const Log& log = rig.card->log;
    const auto first = std::find_if(
        log.begin(), log.end(), [](const APDUCommand& c) { return isControlQuery(c) && c.data[6] == kUserPinObject; });
    ASSERT_NE(first, log.end());
    for (const auto& cmd : log) {
        if (cmd.ins == 0xCB && cmd.data.size() > 6 && cmd.data[6] == kUserPinObject) {
            EXPECT_TRUE(sameCommand(cmd, *first));
        }
    }
    // No VERIFY without a value, for this PIN or any other.
    EXPECT_TRUE(commandsOtherThanReads(log, 0).empty());

    // The row is confirmed all the same: the confirmation went on to the next PIN.
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->state, PinState::Transport);
    EXPECT_EQ(sign->retriesLeft, 3);
    const auto* puk = entryOf(entries, kUnblockingPinId);
    ASSERT_NE(puk, nullptr);
    EXPECT_EQ(puk->state, PinState::Operational);
    EXPECT_EQ(puk->retriesLeft, 5);
}

// A PIN with no uses left is blocked like one with no tries left, and unblocks nothing.
TEST(Pkcs15CardState, PinWithNoUsesLeftIsBlocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredShapeBCard();
    state.exhaustPukUses();
    auto rig = measuredRig("Measured Reader (no uses left)", state);

    const auto entries = host.plugin->getPINList(*rig.session);

    const auto* puk = entryOf(entries, kUnblockingPinId);
    ASSERT_NE(puk, nullptr);
    EXPECT_EQ(puk->state, PinState::Blocked);
    EXPECT_EQ(puk->usesLeft, 0);
    EXPECT_EQ(puk->retriesLeft, 5);
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_FALSE(sign->unblockable);
    EXPECT_FALSE(sign->unblockedBy.has_value());
    EXPECT_NE(sign->recovery, PinRecovery::HolderViaPuk);
}

// The authentication states the conditions name are looked for together: each one's own number is asked before
// any DF is asked through, so the identifier no object defines does not keep the others waiting.
TEST(Pkcs15CardState, OwnNumbersAreAskedBeforeAnyDfIsAskedThrough)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (search order)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    const auto queries = objectQueries(rig.card->log);
    const auto at = [&](const ObjectQuery& which) {
        return static_cast<std::size_t>(std::ranges::find(queries, which) - queries.begin());
    };
    // The first number only a search asks for: 01 in the root, where the user PIN's condition is looked for.
    const std::size_t rootAskedThrough = at({kMf, false, 0x01});
    ASSERT_LT(rootAskedThrough, queries.size());
    EXPECT_LT(at({kSignatureDf, false, 0x29}), rootAskedThrough);
    EXPECT_LT(at({kSignatureDf, false, 0x2C}), rootAskedThrough);
    // And every PIN was read before the first search began.
    EXPECT_LT(at({kMf, true, kUnblockingPinObject}), at({kSignatureDf, false, 0x29}));
    EXPECT_LT(at({kMf, true, kUnblockingPinObject}), at({kSignatureDf, false, 0x2C}));
}

// An object only asking the DF through finds decides what is published. Here the signature PIN's tries are
// reset by whoever holds its transport identifier, and the object that defines that identifier names a key
// beside the PIN itself: resetting them is then the issuer's. Without the object, nothing would be known.
TEST(Pkcs15CardState, ObjectFoundByAskingTheDfThroughDecidesWhatIsPublished)
{
    const std::vector<std::uint8_t> resetByTransportIdentifier = {0x00, 0x2C, 0x2C, 0x00, 0x05, 0x05,
                                                                  0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05};
    auto withoutKey = measuredCardWithActiveKey();
    withoutKey.setAcl(kSignatureDf, kSignaturePinObject, resetByTransportIdentifier);
    auto withKey = withoutKey;
    withKey.object(kSignatureDf, 0x01).crts.push_back({0xB8, 0x08, 0x00, 0x31});

    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto plain = measuredRig("Measured Reader (definition without a key)", withoutKey);
    auto keyed = measuredRig("Measured Reader (definition with a key)", withKey);

    const auto plainEntries = host.plugin->getPINList(*plain.session);
    const auto keyedEntries = host.plugin->getPINList(*keyed.session);

    const auto* plainSign = entryOf(plainEntries, kSignaturePinId);
    const auto* keyedSign = entryOf(keyedEntries, kSignaturePinId);
    ASSERT_NE(plainSign, nullptr);
    ASSERT_NE(keyedSign, nullptr);
    EXPECT_EQ(plainSign->recovery, PinRecovery::Unknown);
    EXPECT_FALSE(plainSign->blockedGuidance.has_value());
    EXPECT_EQ(keyedSign->recovery, PinRecovery::IssuerProcess);
    EXPECT_TRUE(keyedSign->blockedGuidance.has_value());
    // The object was found at the first number of the range, after its identifier's own number held nothing.
    const auto queries = objectQueries(keyed.card->log);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x2C}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x01}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x02}), 0u)
        << "the DF was asked on after its question was settled";
}

// A search for an authentication state that the time allowed for searching cut short, and every search it
// left unfinished, says nothing about the card. The condition is then not resolved and the family's offer
// stands; it is not read as "no object defines the identifier", which here would take the offer away.
TEST(Pkcs15CardState, SearchThatDidNotFinishLeavesTheConditionUnresolved)
{
    using namespace std::chrono_literals;
    // The signature PIN's value may be changed by whoever holds identifier 03. The unblocking code grants it by
    // itself, so with no object of the signature DF defining it otherwise, the card proves that the signature
    // PIN cannot change its own value.
    auto state = measuredCardWithActiveKey();
    state.setAcl(kSignatureDf, kSignaturePinObject,
                 {0x00, 0x03, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05});
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto searched = measuredRig("Measured Reader (searched through)", state);
        const auto entries = host.plugin->getPINList(*searched.session);
        const auto* sign = entryOf(entries, kSignaturePinId);
        ASSERT_NE(sign, nullptr);
        EXPECT_FALSE(sign->canChange);
        EXPECT_FALSE(sign->activatable);
    }

    // The same card, slow once: the first number only a search asks for takes all the time there is. That is
    // in the root, which goes first; the signature DF is then never asked through.
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (slow search)", state);
    auto slept = std::make_shared<bool>(false);
    answerInstead(rig, [slept](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isControlQuery(cmd) && cmd.data[6] == 0x01 && !*slept) {
            *slept = true;
            std::this_thread::sleep_for(kBudget + 50ms);
        }
        return std::nullopt;
    });

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_TRUE(*slept);
    ASSERT_EQ(entries.size(), 4u);
    const auto queries = objectQueries(rig.card->log);
    // Each question's own number was asked before the time ran out; nothing was asked after.
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x03}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x29}), 1u);
    EXPECT_EQ(countOf(queries, {kMf, false, 0x01}), 1u);
    EXPECT_LT(std::ranges::find(queries, ObjectQuery{kSignatureDf, false, 0x29}),
              std::ranges::find(queries, ObjectQuery{kMf, false, 0x01}));
    EXPECT_EQ(queries.back(), (ObjectQuery{kMf, false, 0x01})) << "the search went on past the time it had";
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x01}), 0u);
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->state, PinState::Transport);
    EXPECT_TRUE(sign->canChange);
    EXPECT_TRUE(sign->activatable);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_TRUE(user->canChange);
    EXPECT_TRUE(user->unblockable) << "the directory names who unblocks it, however the search ended";
    EXPECT_EQ(sign->unblockStyle, LibreSCRS::Plugin::UnblockStyle::ResetOnly);

    // The session does not search again: the time is spent for as long as it lives.
    const std::size_t mark = rig.card->log.size();
    const auto again = host.plugin->getPINList(*rig.session);
    EXPECT_EQ(objectQueries(rig.card->log, mark), listingReads());
    const auto* signAgain = entryOf(again, kSignaturePinId);
    ASSERT_NE(signAgain, nullptr);
    EXPECT_TRUE(signAgain->canChange);
}

// A PIN of which only the control part was read, with no tries left: the counter is the card's, and a PIN
// without tries is blocked whatever mode it is in.
TEST(Pkcs15CardState, ControlOnlyPinWithNoTriesLeftIsBlocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredShapeBCard();
    state.blockPin(kUserPinRef);
    auto rig = measuredRig("Measured Reader (no tries, no usage part)", state);
    answerInstead(rig, [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isUsageQuery(cmd) && cmd.data[6] == kUserPinObject)
            return APDUResponse{{}, 0x69, 0x82};
        return std::nullopt;
    });

    const auto entries = host.plugin->getPINList(*rig.session);

    ASSERT_EQ(entries.size(), 4u);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->state, PinState::Blocked);
    EXPECT_EQ(user->retriesLeft, 0);
    EXPECT_EQ(user->retriesMax, 3);
    // Who could unblock it is in the conditions of an object read whole: nothing is offered.
    EXPECT_FALSE(user->unblockable);
    EXPECT_FALSE(user->unblockedBy.has_value());
    EXPECT_EQ(user->recovery, PinRecovery::Unknown);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// A PIN whose object is read as not active is not a PIN the holder has.
TEST(Pkcs15CardState, InactivePinIsNotListed)
{
    for (const std::uint8_t lifeCycle : {0x03, 0x04, 0x0F}) {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredShapeBCard();
        state.setPinLcs(kUserPinRef, lifeCycle);
        auto rig = measuredRig("Measured Reader (inactive PIN)", state);

        const auto entries = host.plugin->getPINList(*rig.session);

        EXPECT_EQ(entries.size(), 3u) << "life cycle " << static_cast<unsigned>(lifeCycle);
        EXPECT_EQ(entryOf(entries, kUserPinId), nullptr);
        EXPECT_NE(entryOf(entries, kCanId), nullptr);
        EXPECT_NE(entryOf(entries, kSignaturePinId), nullptr);
        EXPECT_NE(entryOf(entries, kUnblockingPinId), nullptr);
    }
}

// The card access number is not asked about: its object is not asked for, and it is not presented.
TEST(Pkcs15CardState, CanIsNotQueried)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (card access number)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    for (const auto& q : objectQueries(rig.card->log))
        EXPECT_FALSE(q.df == kMf && q.object == kCanObject) << q;
    for (const auto& cmd : rig.card->log)
        EXPECT_FALSE(cmd.ins == 0x20 && cmd.p2 == kCanId.reference) << "the card access number was presented";
}

// ---------------------------------------------------------------------------
// What one session remembers between calls.
// ---------------------------------------------------------------------------

TEST(Pkcs15SessionMemory, SecondListingSendsNoSearchQuery)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (second listing)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    const std::size_t mark = rig.card->log.size();
    // The first listing searched: for the two states the signature PIN's conditions name, and in the root for
    // the one the user PIN's conditions name, as far as the first number the root holds and does not show.
    const auto first = objectQueries(rig.card->log);
    EXPECT_EQ(countOf(first, {kMf, false, 0x03}), 0u);
    EXPECT_EQ(countOf(first, kSearchInSignatureDf), 1u);
    EXPECT_EQ(countOf(first, {kSignatureDf, false, 0x2C}), 1u);
    EXPECT_EQ(countOf(first, {kSignatureDf, false, 0x01}), 1u);
    EXPECT_EQ(countOf(first, {kMf, false, 0x01}), 1u);

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    // The second one reads the PINs' and the keys' own objects and nothing else: no search, found or not, and
    // no confirmation.
    EXPECT_EQ(objectQueries(rig.card->log, mark), listingReads());
}

TEST(Pkcs15SessionMemory, SearchIsRepeatedAfterClearCredentials)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (cleared)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    const auto first = objectQueries(rig.card->log);
    host.plugin->clearCredentials(*rig.session);
    const std::size_t mark = rig.card->log.size();

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    const auto again = objectQueries(rig.card->log, mark);
    EXPECT_EQ(countOf(again, kSearchInSignatureDf), 1u);
    EXPECT_EQ(countOf(again, {kSignatureDf, false, 0x01}), 1u);
    EXPECT_EQ(countOf(again, {kMf, false, 0x01}), 1u);
    EXPECT_EQ(again, first) << "the listing after the clear is not the first one again";
}

TEST(Pkcs15SessionMemory, MarkerConfirmationIsRememberedInTheSession)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (confirmation)");

    // Reading the certificates confirms the row, by reading the first PIN of the directory that is no card
    // access number: its control part says what the object is, and nothing else of it is asked for. The key
    // table built in the same call then asks whether the PINs the keys name are active: the same part of each.
    static_cast<void>(host.plugin->readCertificates(*rig.session));
    const ObjectQuery userPinControl{kMf, false, kUserPinObject};
    const ObjectQuery signaturePinControl{kSignatureDf, false, kSignaturePinObject};
    EXPECT_EQ(objectQueries(rig.card->log),
              (std::vector<ObjectQuery>{userPinControl, userPinControl, signaturePinControl}));
    const std::size_t afterKeys = rig.card->log.size();

    // The listing after it reads that PIN once, for itself.
    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    EXPECT_EQ(countOf(objectQueries(rig.card->log, afterKeys), userPinControl), 1u);
    const std::size_t afterFirstListing = rig.card->log.size();

    // And the one after that sends as many queries as there are objects, and parts of them, to read.
    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    EXPECT_EQ(objectQueries(rig.card->log, afterFirstListing), listingReads());
}

// The session is cleared while a call is reading the card. What that call learned is not written into the
// session that exists afterwards: the next call confirms and searches again.
TEST(Pkcs15SessionMemory, ClearDuringACallIsNotRevived)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (cleared during a call)");
    auto cleared = std::make_shared<bool>(false);
    answerInstead(rig,
                  [cleared, plugin = host.plugin.get(),
                   session = rig.session.get()](const APDUCommand& cmd) -> std::optional<APDUResponse> {
                      // From inside the card's answer: the call holds no lock of the plugin while it talks to the card,
                      // or this would never return.
                      if (cmd.ins == 0xCB && !*cleared) {
                          *cleared = true;
                          plugin->clearCredentials(*session);
                      }
                      return std::nullopt;
                  });

    const auto interrupted = host.plugin->getPINList(*rig.session);
    ASSERT_TRUE(*cleared);
    EXPECT_EQ(interrupted.size(), 4u);
    const std::size_t mark = rig.card->log.size();

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    const auto next = objectQueries(rig.card->log, mark);
    // Confirmed again (the user PIN is read twice: to confirm, and to list) and searched again.
    EXPECT_EQ(countOf(next, {kMf, false, kUserPinObject}), 2u);
    EXPECT_EQ(countOf(next, kSearchInSignatureDf), 1u);
    EXPECT_EQ(countOf(next, {kSignatureDf, false, 0x01}), 1u);
    EXPECT_EQ(countOf(next, {kMf, false, 0x01}), 1u);
}

// One thread lists, another clears the same session. Both finish, and every listing returns a list or fails:
// the listing works on its own copy of what the session remembers, never on the session's.
TEST(Pkcs15SessionMemory, ConcurrentClearCredentialsIsSafe)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (concurrent clear)");
    constexpr int rounds = 200;

    std::atomic<bool> done{false};
    std::atomic<int> clears{0};
    std::thread clearing([&] {
        while (!done.load()) {
            host.plugin->clearCredentials(*rig.session);
            ++clears;
            std::this_thread::yield();
        }
    });

    int listed = 0, failed = 0;
    for (int round = 0; round < rounds; ++round) {
        try {
            const auto entries = host.plugin->getPINList(*rig.session);
            EXPECT_EQ(entries.size(), 4u);
            ++listed;
        } catch (const std::exception&) {
            ++failed;
        }
    }
    done = true;
    clearing.join();

    EXPECT_EQ(listed + failed, rounds);
    EXPECT_GT(clears.load(), 0);
    EXPECT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// ===========================================================================
// Many questions at once: the order the card is asked in.
// ===========================================================================

namespace {

using Question = pkcs15::PKCS15Card::AuthStateQuestion;

// What the directories of the measured card say its PINs and keys hold, DF by DF.
std::vector<std::uint8_t> heldOnTheMeasuredCard(std::span<const std::uint8_t> df)
{
    if (std::ranges::equal(df, kInMf))
        return {kCanObject, kUserPinObject, kUnblockingPinObject};
    if (std::ranges::equal(df, kInSignatureDf))
        return {kSignaturePinObject, 0x46};
    return {0x47};
}

// No (DF, part, number) was asked for twice.
void expectNoQueryRepeated(const std::vector<ObjectQuery>& queries)
{
    for (std::size_t i = 0; i < queries.size(); ++i) {
        for (std::size_t j = i + 1; j < queries.size(); ++j)
            EXPECT_FALSE(queries[i] == queries[j]) << queries[i] << " was asked twice";
    }
}

} // namespace

// The questions one listing and the key of the measured card bring, at the pace that card answers at: 85 ms a
// query. Both questions of the signature DF are settled -- one found by asking the DF through, one proven to
// have no object -- and the root, asked last, ends at the first number it holds and does not show.
TEST(Pkcs15SdoRead, QuestionsOfOneCallAtTheCardsPace)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    rig.card.object(kSignatureDf, 0x01).crts.push_back({0xA4, 0x08, 0x00, 0x03});
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
    const std::vector<Question> questions = {
        {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);

    ASSERT_EQ(answers.size(), 4u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    ASSERT_EQ(answers[1].kind, Kind::Found);
    // The object as the card holds it reaches the caller: both of its references.
    ASSERT_EQ(answers[1].object->crts.size(), 2u);
    EXPECT_EQ(answers[1].object->crts[1][3], 0x03);
    EXPECT_EQ(answers[2].kind, Kind::Found);
    EXPECT_EQ(answers[3].kind, Kind::Absent);
    // Four own numbers, thirty numbers of the signature DF, and the one number of the root.
    const auto queries = objectQueries(rig.log());
    expectNoQueryRepeated(queries);
    ASSERT_EQ(queries.size(), 35u);
    EXPECT_EQ(queries.back(), (ObjectQuery{kMf, false, 0x01}));
    EXPECT_EQ(memory.spent, 85ms * 35);
    EXPECT_LT(memory.spent, kBudget);
    EXPECT_EQ(memory.authStates.at(StateKey{kInMf, 0x13}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Absent);
}

// The same questions and pace on a card whose root shows every number it holds: the root, asked through last,
// is then where the time runs out.
TEST(Pkcs15SdoRead, BudgetEndsTheLastPassAtTheCardsPace)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    // The object that defines the transport identifier names the unblocking code too.
    rig.card.object(kSignatureDf, 0x01).crts.push_back({0xA4, 0x08, 0x00, 0x03});
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
    const std::vector<Question> questions = {
        {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);

    ASSERT_EQ(answers.size(), 4u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    ASSERT_EQ(answers[1].kind, Kind::Found);
    ASSERT_TRUE(answers[1].object.has_value());
    EXPECT_EQ(answers[1].object->authId, 0x2C);
    EXPECT_EQ(answers[1].object->df, kInSignatureDf);
    // The object as the card holds it reaches the caller: both of its references.
    ASSERT_EQ(answers[1].object->crts.size(), 2u);
    EXPECT_EQ(answers[1].object->crts[1][3], 0x03);
    ASSERT_EQ(answers[2].kind, Kind::Found);
    EXPECT_EQ(answers[2].object->authId, 0x29);
    EXPECT_EQ(answers[3].kind, Kind::Absent);

    const auto queries = objectQueries(rig.log());
    expectNoQueryRepeated(queries);
    // Each question's own number, DF by DF; then the signature DF, which has two questions open, from 01 to 1F
    // without the number its PIN holds; then the root, until the budget is used up.
    std::vector<ObjectQuery> expected = {
        {kMf, false, 0x13}, {kSignatureDf, false, 0x2C}, {kSignatureDf, false, 0x29}, {kSignatureDf, false, 0x22}};
    for (std::uint8_t number = 0x01; number <= 0x1F; ++number) {
        if (number != kSignaturePinObject)
            expected.push_back({kSignatureDf, false, number});
    }
    // 02 is the card access number's and 06 the user PIN's.
    for (const std::uint8_t number :
         {0x01, 0x03, 0x04, 0x05, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10})
        expected.push_back({kMf, false, number});
    EXPECT_EQ(queries, expected);
    EXPECT_EQ(memory.spent, 85ms * 48);
    EXPECT_GE(memory.spent, kBudget);

    // All four are remembered, the one the budget cut as "not known".
    EXPECT_EQ(memory.authStates.at(StateKey{kInMf, 0x13}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Absent);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x2C}).kind, Kind::Found);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x29}).kind, Kind::Found);
    rig.conn.clearHistory();
    const auto again = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);
    EXPECT_TRUE(rig.log().empty());
    ASSERT_EQ(again.size(), 4u);
    EXPECT_EQ(again[0].kind, Kind::Unresolved);
    EXPECT_EQ(again[1].kind, Kind::Found);
    EXPECT_EQ(again[3].kind, Kind::Absent);
    // And the search for one question reads the same memory.
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x22, {}, memory, clock).kind, Kind::Absent);
    EXPECT_TRUE(rig.log().empty());
}

// The questions a listing alone brings on the measured card, at the same pace: five queries settle what can be
// settled.
TEST(Pkcs15SdoRead, QuestionsOfAListingAtTheCardsPace)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
    const std::vector<Question> questions = {{kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);

    ASSERT_EQ(answers.size(), 3u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    EXPECT_EQ(answers[1].kind, Kind::Found);
    EXPECT_EQ(answers[2].kind, Kind::Found);
    // The three own numbers; one question open in each DF, so the one named first goes first: the root, which
    // ends at its first number; then the signature DF, whose first number settles its question.
    EXPECT_EQ(objectQueries(rig.log()), (std::vector<ObjectQuery>{{kMf, false, 0x13},
                                                                  {kSignatureDf, false, 0x2C},
                                                                  {kSignatureDf, false, 0x29},
                                                                  {kMf, false, 0x01},
                                                                  {kSignatureDf, false, 0x01}}));
    EXPECT_EQ(memory.spent, 85ms * 5);
}

// On a root that shows every number, the same listing is settled whole inside the budget.
TEST(Pkcs15SdoRead, QuestionsOfAListingAreAllSettledInsideTheBudget)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
    const std::vector<Question> questions = {{kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);

    ASSERT_EQ(answers.size(), 3u);
    EXPECT_EQ(answers[0].kind, Kind::Absent);
    EXPECT_EQ(answers[1].kind, Kind::Found);
    EXPECT_EQ(answers[2].kind, Kind::Found);
    EXPECT_LT(memory.spent, kBudget);
    const auto queries = objectQueries(rig.log());
    expectNoQueryRepeated(queries);
    const auto rootDone = std::ranges::find(queries, ObjectQuery{kMf, false, 0x1F});
    const auto signatureDfBegun = std::ranges::find(queries, ObjectQuery{kSignatureDf, false, 0x01});
    ASSERT_NE(rootDone, queries.end());
    ASSERT_NE(signatureDfBegun, queries.end());
    EXPECT_LT(rootDone, signatureDfBegun);
    // The pass through the signature DF ends with the answer that settles its one question.
    EXPECT_EQ(queries.back(), (ObjectQuery{kSignatureDf, false, 0x01}));
}

// One pass through a DF answers every question open in it, and ends when none is open.
TEST(Pkcs15SdoRead, OnePassAnswersEveryOpenQuestionOfItsDf)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> questions = {{kInSignatureDf, 0x2A}, {kInSignatureDf, 0x2C}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);

    ASSERT_EQ(answers.size(), 2u);
    ASSERT_EQ(answers[0].kind, Kind::Found);
    EXPECT_EQ(answers[0].object->authId, 0x2A);
    ASSERT_EQ(answers[1].kind, Kind::Found);
    EXPECT_EQ(answers[1].object->authId, 0x2C);
    // Two own numbers, then 01 (which defines 2C) and 02 (which defines 2A): nothing after that.
    EXPECT_EQ(objectQueries(rig.log()), (std::vector<ObjectQuery>{{kSignatureDf, false, 0x2A},
                                                                  {kSignatureDf, false, 0x2C},
                                                                  {kSignatureDf, false, 0x01},
                                                                  {kSignatureDf, false, 0x02}}));
}

// A question's own number is not asked again by the pass, and the numbers held by PINs and keys are left out of
// the pass but not of the question's own query.
TEST(Pkcs15SdoRead, PassLeavesOutWhatWasAskedAndWhatIsHeld)
{
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    // 13 is the number the unblocking code holds in the root; 0E holds nothing.
    const std::vector<Question> questions = {{kInMf, 0x13}, {kInMf, 0x0E}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);

    ASSERT_EQ(answers.size(), 2u);
    EXPECT_EQ(answers[0].kind, Kind::Absent);
    EXPECT_EQ(answers[1].kind, Kind::Absent);
    const auto queries = objectQueries(rig.log());
    expectNoQueryRepeated(queries);
    EXPECT_EQ(countOf(queries, {kMf, false, 0x13}), 1u);
    EXPECT_EQ(countOf(queries, {kMf, false, 0x0E}), 1u);
    EXPECT_EQ(countOf(queries, {kMf, false, kCanObject}), 0u);
    EXPECT_EQ(countOf(queries, {kMf, false, kUserPinObject}), 0u);
    // 2 own numbers, and 31 less the three held and the one asked already.
    EXPECT_EQ(queries.size(), 2u + 31u - 3u - 1u);
}

// The DF with more questions open is asked through first, wherever it stands among the questions.
TEST(Pkcs15SdoRead, DfWithMoreOpenQuestionsIsAskedThroughFirst)
{
    SdoReaderRig rig;
    showEveryNumberOfTheRoot(rig.card);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> questions = {{kInMf, 0x13}, {kInSignatureDf, 0x22}, {kInSignatureDf, 0x23}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);

    ASSERT_EQ(answers.size(), 3u);
    for (const auto& answer : answers)
        EXPECT_EQ(answer.kind, Kind::Absent);
    const auto queries = objectQueries(rig.log());
    expectNoQueryRepeated(queries);
    // All three own numbers come before any pass.
    ASSERT_GE(queries.size(), 4u);
    EXPECT_EQ(queries[0], (ObjectQuery{kMf, false, 0x13}));
    EXPECT_EQ(queries[1], (ObjectQuery{kSignatureDf, false, 0x22}));
    EXPECT_EQ(queries[2], (ObjectQuery{kSignatureDf, false, 0x23}));
    EXPECT_EQ(queries[3], (ObjectQuery{kSignatureDf, false, 0x01}));
    EXPECT_LT(std::ranges::find(queries, ObjectQuery{kSignatureDf, false, 0x1F}),
              std::ranges::find(queries, ObjectQuery{kMf, false, 0x01}));
}

// With the budget spent nothing is asked and nothing is recorded; a question that names no object and one that
// is asked twice change nothing either.
TEST(Pkcs15SdoRead, QuestionsThatAreNotSearchedForLeaveNothingBehind)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory spent;
    spent.spent = kBudget;
    const std::vector<Question> questions = {{kInSignatureDf, 0x29}, {kInMf, 0x13}};
    for (const auto& answer : card.authStatesFor(questions, heldOnTheMeasuredCard, spent))
        EXPECT_EQ(answer.kind, Kind::Unresolved);
    EXPECT_TRUE(rig.log().empty());
    EXPECT_TRUE(spent.authStates.empty());

    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> odd = {{kInSignatureDf, 0x00}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x29}};
    const auto answers = card.authStatesFor(odd, heldOnTheMeasuredCard, memory);
    ASSERT_EQ(answers.size(), 3u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    EXPECT_EQ(answers[1].kind, Kind::Found);
    EXPECT_EQ(answers[2].kind, Kind::Found);
    EXPECT_EQ(getDataCount(rig.log()), 1u);
    EXPECT_EQ(memory.authStates.size(), 1u);
}

// The budget ending the first round: the questions whose own number was asked are remembered as "not known",
// the one nothing was asked for is not remembered at all.
TEST(Pkcs15SdoRead, BudgetEndingTheFirstRoundLeavesTheRestUnasked)
{
    using namespace std::chrono_literals;
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::chrono::steady_clock::time_point start{1h};
    const pkcs15::PKCS15Card::SearchClock clock = [&] {
        return getDataCount(rig.log()) >= 1 ? start + kBudget : start;
    };
    const std::vector<Question> questions = {{kInMf, 0x13}, {kInSignatureDf, 0x29}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock);

    ASSERT_EQ(answers.size(), 2u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    EXPECT_EQ(answers[1].kind, Kind::Unresolved);
    EXPECT_EQ(getDataCount(rig.log()), 1u);
    EXPECT_TRUE(memory.authStates.contains(StateKey{kInMf, 0x13}));
    EXPECT_FALSE(memory.authStates.contains(StateKey{kInSignatureDf, 0x29}));
}

// The control part of a PIN object alone: one query, and the usage part is neither asked for nor set.
TEST(Pkcs15SdoRead, ControlPartAloneIsOneQuery)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    const auto object = card.readPinObjectControl(pinNamed(kUserPinRef), kInMf);

    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(object->type, 0x1041);
    EXPECT_EQ(object->df, kInMf);
    EXPECT_EQ(object->counters.retriesLeft, 3);
    EXPECT_FALSE(object->usage.has_value());
    EXPECT_EQ(objectQueries(rig.log()), (std::vector<ObjectQuery>{{kMf, false, kUserPinObject}}));
    // Whatever the whole read refuses, this one refuses too.
    rig.conn.clearHistory();
    EXPECT_FALSE(card.readPinObjectControl(pinNamed(0xE6), kInMf).has_value());
    EXPECT_TRUE(rig.log().empty());
    EXPECT_FALSE(card.readPinObjectControl(pinNamed(0x29), kInSignatureDf).has_value());
}

// ---------------------------------------------------------------------------
// A number the card would not answer for is not a number that holds nothing.
// ---------------------------------------------------------------------------

// Only "there is no such object" says a number is empty. An object the card holds and does not show may be the
// one looked for: the question stays open, it is not answered "none".
TEST(Pkcs15SdoRead, ClosedObjectInTheRangeLeavesTheSearchUnresolved)
{
    SdoReaderRig rig;
    rig.card.closeObject(kSignatureDf, 0x19);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    // What is found before the closed number is found.
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x2C, {}, memory).kind, Kind::Found);

    rig.conn.clearHistory();
    const auto state = authStateFor(card, kInSignatureDf, 0x22, {}, memory);

    EXPECT_EQ(state.kind, Kind::Unresolved);
    EXPECT_FALSE(state.object.has_value());
    // The search ends at the closed number: nothing after it could make the answer "none".
    const auto queries = objectQueries(rig.log());
    ASSERT_FALSE(queries.empty());
    EXPECT_EQ(queries.back(), (ObjectQuery{kSignatureDf, false, 0x19}));
    // And that is remembered, so the question is not asked again.
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Unresolved);
    rig.conn.clearHistory();
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x22, {}, memory).kind, Kind::Unresolved);
    EXPECT_TRUE(rig.log().empty());
}

TEST(Pkcs15SdoRead, ClosedObjectInTheRangeLeavesEveryOpenQuestionOfItsDfUnresolved)
{
    SdoReaderRig rig;
    rig.card.closeObject(kSignatureDf, 0x19);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> questions = {
        {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x22}, {kInSignatureDf, 0x23}, {kInApplicationDf, 0x22}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);

    ASSERT_EQ(answers.size(), 4u);
    EXPECT_EQ(answers[0].kind, Kind::Found);
    EXPECT_EQ(answers[1].kind, Kind::Unresolved);
    EXPECT_EQ(answers[2].kind, Kind::Unresolved);
    // Another DF is another matter.
    EXPECT_EQ(answers[3].kind, Kind::Absent);
    const auto queries = objectQueries(rig.log());
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x19}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x1A}), 0u) << "the DF was asked on past the closed number";
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x23}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x2C}).kind, Kind::Found);
    EXPECT_EQ(memory.authStates.at(StateKey{kInApplicationDf, 0x22}).kind, Kind::Absent);
}

// The question's own number closed: the same, after one query.
TEST(Pkcs15SdoRead, ClosedObjectAtTheQuestionsOwnNumberLeavesItUnresolved)
{
    {
        SdoReaderRig rig;
        rig.card.closeObject(kSignatureDf, 0x29);
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;
        EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x29, {}, memory).kind, Kind::Unresolved);
        EXPECT_EQ(getDataCount(rig.log()), 1u);
        EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x29}).kind, Kind::Unresolved);
    }
    SdoReaderRig rig;
    rig.card.closeObject(kSignatureDf, 0x29);
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> questions = {{kInSignatureDf, 0x29}, {kInSignatureDf, 0x2C}};
    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);
    ASSERT_EQ(answers.size(), 2u);
    EXPECT_EQ(answers[0].kind, Kind::Unresolved);
    EXPECT_EQ(answers[1].kind, Kind::Unresolved);
    EXPECT_EQ(getDataCount(rig.log()), 1u);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x29}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x2C}).kind, Kind::Unresolved);
}

// Every refusal but "no such object" is read that way, whatever it says.
TEST(Pkcs15SdoRead, OnlyNoSuchObjectMeansTheNumberIsEmpty)
{
    for (const std::uint16_t refusal : {0x6982, 0x6A82, 0x6D00, 0x6E00, 0x6F00, 0x6985}) {
        SdoReaderRig rig;
        rig.answerInstead = [refusal](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isControlQuery(cmd) && cmd.data[6] == 0x0A)
                return APDUResponse{{}, static_cast<std::uint8_t>(refusal >> 8), static_cast<std::uint8_t>(refusal)};
            return std::nullopt;
        };
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory one;
        EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x22, {}, one).kind, Kind::Unresolved) << std::hex << refusal;
        pkcs15::SdoSearchMemory many;
        const std::vector<Question> questions = {{kInSignatureDf, 0x22}};
        EXPECT_EQ(card.authStatesFor(questions, heldOnTheMeasuredCard, many)[0].kind, Kind::Unresolved)
            << std::hex << refusal;
    }
    // "No such object" at every number, and objects of another kind where the card holds some: none.
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory one;
    EXPECT_EQ(authStateFor(card, kInSignatureDf, 0x22, {}, one).kind, Kind::Absent);
    pkcs15::SdoSearchMemory many;
    const std::vector<Question> questions = {{kInSignatureDf, 0x22}};
    EXPECT_EQ(card.authStatesFor(questions, heldOnTheMeasuredCard, many)[0].kind, Kind::Absent);
}

// An answer the card gives as a success and that does not read as an object may be the object looked for, in a
// form this reading does not know: it leaves the question open, like a refusal.
TEST(Pkcs15SdoRead, AnswerThatIsNoObjectLeavesTheSearchUnresolved)
{
    SdoReaderRig rig;
    rig.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isControlQuery(cmd) && cmd.data[6] == 0x0A)
            return APDUResponse{{0x70, 0x03, 0x01, 0x02, 0x03}, 0x90, 0x00};
        return std::nullopt;
    };
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;

    const auto state = authStateFor(card, kInSignatureDf, 0x22, {}, memory);

    EXPECT_EQ(state.kind, Kind::Unresolved);
    const auto queries = objectQueries(rig.log());
    ASSERT_FALSE(queries.empty());
    EXPECT_EQ(queries.back(), (ObjectQuery{kSignatureDf, false, 0x0A}));
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Unresolved);
    // An object of another kind, read whole, is still only "not this one": 12 and 19 hold PINs.
    SdoReaderRig whole;
    pkcs15::PKCS15Card wholeCard(whole.channel);
    pkcs15::SdoSearchMemory wholeMemory;
    EXPECT_EQ(authStateFor(wholeCard, kInSignatureDf, 0x22, {}, wholeMemory).kind, Kind::Absent);
}

TEST(Pkcs15SdoRead, AnswerThatIsNoObjectLeavesEveryOpenQuestionOfItsDfUnresolved)
{
    SdoReaderRig rig;
    rig.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isControlQuery(cmd) && cmd.data[6] == 0x0A)
            return APDUResponse{{0x70, 0x03, 0x01, 0x02, 0x03}, 0x90, 0x00};
        return std::nullopt;
    };
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    const std::vector<Question> questions = {{kInSignatureDf, 0x2C}, {kInSignatureDf, 0x22}, {kInSignatureDf, 0x23}};

    const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory);

    ASSERT_EQ(answers.size(), 3u);
    EXPECT_EQ(answers[0].kind, Kind::Found);
    EXPECT_EQ(answers[1].kind, Kind::Unresolved);
    EXPECT_EQ(answers[2].kind, Kind::Unresolved);
    const auto queries = objectQueries(rig.log());
    EXPECT_EQ(queries.back(), (ObjectQuery{kSignatureDf, false, 0x0A}));
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x22}).kind, Kind::Unresolved);
    EXPECT_EQ(memory.authStates.at(StateKey{kInSignatureDf, 0x23}).kind, Kind::Unresolved);
}

// ===========================================================================
// The keys of the measured card behind the plugin: what each key's own object
// says of it right now, and what the session's key table keeps.
// ===========================================================================

namespace {

using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;

constexpr std::uint8_t kAuthenticationKeyRef = 0x47;

// The rule of the signature key with @p condition in the place of its activation condition.
Bytes signatureKeyRuleActivatedBy(ScriptedSdoCard& card, std::uint8_t condition)
{
    Bytes rule = card.key(kSignatureKeyRef).acl;
    rule.at(kActivationCondition) = condition;
    return rule;
}

std::size_t readBinaryCount(const Log& log, std::size_t mark)
{
    return static_cast<std::size_t>(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(),
                                                  [](const APDUCommand& c) { return c.ins == 0xB0; }));
}

// What the test hands to sign: 48 bytes, the width of the signature key's curve.
const std::vector<std::uint8_t> kDigest(48, 0xA5);

// A rig whose card answers no GET DATA (6D00) while @p refusing holds true.
SdoRig rigRefusingGetData(const std::string& readerName, const ScriptedSdoCard& state,
                          const std::shared_ptr<bool>& refusing)
{
    auto rig = measuredRig(readerName, state);
    answerInstead(rig, [refusing](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (cmd.ins == 0xCB && *refusing)
            return APDUResponse{{}, 0x6D, 0x00};
        return std::nullopt;
    });
    return rig;
}

} // namespace

TEST(Pkcs15KeyState, DeactivatedKeyIsPending)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Key Reader (pending)", measuredCardWithKeys());

    const auto keys = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(keys.size(), 2u);
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_TRUE(key->activationPending);
    // The key's own object was asked for, in the DF the key lives in.
    EXPECT_EQ(countOf(objectQueries(rig.card->log), {kSignatureDf, false, kSignatureKeyRef}), 1u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// The key's PIN, once it is out of transport mode, is what the card asks for to activate it.
TEST(Pkcs15KeyState, DeactivatedKeyIsActivatable)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Key Reader (activatable)", measuredCardWithKeys());

    const auto keys = host.plugin->readKeys(*rig.session);

    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->protection, KeyProtection::Pin);
    EXPECT_EQ(key->pin, kSignaturePinId);
    EXPECT_TRUE(key->activatable);
    // The PIN being in transport mode right now does not change the answer.
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* pin = entryOf(entries, kSignaturePinId);
    ASSERT_NE(pin, nullptr);
    EXPECT_EQ(pin->state, PinState::Transport);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

TEST(Pkcs15KeyState, ActiveKeyAndKeyWithoutLifeCycleTagAreNotPending)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeys();
    state.setKeyLcs(0x05);
    auto rig = measuredRig("Key Reader (active)", state);

    const auto keys = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(keys.size(), 2u);
    const auto* active = keyOf(keys, signatureKey().id);
    ASSERT_NE(active, nullptr);
    EXPECT_FALSE(active->activationPending);
    EXPECT_FALSE(active->activatable);
    // The authentication key's object carries no life cycle at all.
    const auto* untagged = keyOf(keys, authenticationKey().id);
    ASSERT_NE(untagged, nullptr);
    EXPECT_FALSE(untagged->activationPending);
    EXPECT_FALSE(untagged->activatable);
    EXPECT_EQ(countOf(objectQueries(rig.card->log), {kApplicationDf, false, kAuthenticationKeyRef}), 1u);
}

// A key whose directory record carries no path is placed relative to its application: its object is asked for
// in the application's own DF, and nowhere else.
TEST(Pkcs15KeyState, KeyRecordWithoutAPathIsReadInTheApplicationDf)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeys();
    // The deactivated signature key, held by the application's DF on this card.
    state.objects[kApplicationDf][kSignatureKeyRef] = state.objects[kSignatureDf].at(kSignatureKeyRef);
    state.objects[kSignatureDf].erase(kSignatureKeyRef);
    // Its record as on the measured card, with the path left empty.
    const Bytes label = {'K', 'E', 'Y'};
    const Bytes pathless =
        derTlv(0xA0, joined({derTlv(0x30, joined({derTlv(0x0C, label), derTlv(0x04, {0x22}), {0x02, 0x01, 0x01}})),
                             derTlv(0x30, joined({derTlv(0x04, {0x46}),
                                                  derTlv(0x03, LibreSCRS::TestSupport::kKeyUsageNonRepudiationOnly),
                                                  derTlv(0x02, {kSignatureKeyRef})})),
                             derTlv(0xA1, derTlv(0x30, derTlv(0x30, derTlv(0x04, {}))))}));
    state.files[0x4400] =
        joined({pathless,
                LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage(0x47, kAuthenticationKeyRef, {0x06}, kApplicationDf,
                                                                    false, LibreSCRS::TestSupport::kKeyUsageSign)});
    auto rig = measuredRig("Key Reader (record without a path)", state);

    const auto keys = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(keys.size(), 2u);
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_TRUE(key->activationPending);
    const auto queries = objectQueries(rig.card->log);
    EXPECT_EQ(countOf(queries, {kApplicationDf, false, kSignatureKeyRef}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, kSignatureKeyRef}), 0u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// A deactivated key whose activation asks for something its own PIN does not grant.
TEST(Pkcs15KeyState, KeyWhoseActivationIsNotItsPinIsNotActivatable)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeys();
    ASSERT_EQ(state.key(kAuthenticationKeyRef).acl.at(kActivationCondition), 0x15);
    state.setKeyLcs(0x04, kAuthenticationKeyRef);
    auto rig = measuredRig("Key Reader (another condition)", state);

    const auto keys = host.plugin->readKeys(*rig.session);

    const auto* key = keyOf(keys, authenticationKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->protection, KeyProtection::Pin);
    EXPECT_EQ(key->pin, kUserPinId);
    EXPECT_TRUE(key->activationPending);
    EXPECT_FALSE(key->activatable);
}

TEST(Pkcs15KeyState, InitializingOrTerminatedKeyOffersNothing)
{
    for (const std::uint8_t lifeCycle : {0x03, 0x0F}) {
        SCOPED_TRACE(static_cast<unsigned>(lifeCycle));
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredCardWithKeys();
        state.setKeyLcs(lifeCycle);
        auto rig = measuredRig("Key Reader (not usable)", state);

        const auto keys = host.plugin->readKeys(*rig.session);

        // Still described, under its identity.
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        EXPECT_FALSE(key->canSign);
        EXPECT_FALSE(key->canDecipher);
        EXPECT_FALSE(key->canDerive);
        EXPECT_FALSE(key->canSignPss);
        EXPECT_FALSE(key->activationPending);
        EXPECT_FALSE(key->activatable);
    }
}

// Being deactivated is not a capability: the key is still one that signs.
TEST(Pkcs15KeyState, DeactivatedKeyKeepsItsCapabilities)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto activeState = measuredCardWithKeys();
    activeState.setKeyLcs(0x05);
    auto deactivated = measuredRig("Key Reader (deactivated)", measuredCardWithKeys());
    auto active = measuredRig("Key Reader (activated)", activeState);

    const auto deactivatedKeys = host.plugin->readKeys(*deactivated.session);
    const auto activeKeys = host.plugin->readKeys(*active.session);
    const auto* pending = keyOf(deactivatedKeys, signatureKey().id);
    const auto* usable = keyOf(activeKeys, signatureKey().id);

    ASSERT_NE(pending, nullptr);
    ASSERT_NE(usable, nullptr);
    ASSERT_TRUE(pending->activationPending);
    EXPECT_TRUE(usable->canSign);
    EXPECT_TRUE(pending->canSign);
    EXPECT_EQ(pending->canDecipher, usable->canDecipher);
    EXPECT_EQ(pending->canDerive, usable->canDerive);
    EXPECT_EQ(pending->canSignPss, usable->canSignPss);
}

// The key's state is read by every call: the same session sees the key active once it is.
TEST(Pkcs15KeyState, KeyStateIsFreshAfterAChange)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Key Reader (fresh)", measuredCardWithKeys());

    const auto before = host.plugin->readKeys(*rig.session);
    const auto* pending = keyOf(before, signatureKey().id);
    ASSERT_NE(pending, nullptr);
    ASSERT_TRUE(pending->activationPending);

    rig.card->setKeyLcs(0x05);
    const auto after = host.plugin->readKeys(*rig.session);

    const auto* active = keyOf(after, signatureKey().id);
    ASSERT_NE(active, nullptr);
    EXPECT_FALSE(active->activationPending);
    EXPECT_FALSE(active->activatable);
}

TEST(Pkcs15KeyState, UnderSecureMessagingNoKeyIsPending)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = underSecureMessaging(measuredRig("Key Reader (secure messaging)", measuredCardWithKeys()), *host.plugin);

    const auto keys = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(keys.size(), 2u);
    for (const auto& key : keys) {
        EXPECT_FALSE(key.activationPending);
        EXPECT_FALSE(key.activatable);
    }
    EXPECT_EQ(getDataCount(rig.card->log), 0u) << "an object was asked for under secure messaging";
}

// The one authentication that activates the key is the transport mode of its PIN: leaving that mode would leave
// the key with nothing that activates it, so the way out of transport mode is not offered.
TEST(Pkcs15KeyState, TransportPinThatWouldStrandAKeyIsNotActivatable)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    constexpr std::uint8_t transportIdentifier = 0x2C;
    auto state = measuredCardWithKeys();
    ASSERT_EQ(state.pin(kSignaturePinRef).transportAuthId, transportIdentifier);
    state.setAcl(kSignatureDf, kSignatureKeyRef, signatureKeyRuleActivatedBy(state, transportIdentifier));
    // On the measured card an authentication state grants that identifier to the PIN's normal mode as well.
    state.removeAuthState(kSignatureDf, transportIdentifier);
    auto activeState = state;
    activeState.setKeyLcs(0x05);
    // The measured card's own arrangement under that condition: both modes of the PIN activate the key.
    auto bothModesState = measuredCardWithKeys();
    bothModesState.setAcl(kSignatureDf, kSignatureKeyRef,
                          signatureKeyRuleActivatedBy(bothModesState, transportIdentifier));
    auto rig = measuredRig("Key Reader (stranded)", state);
    auto control = measuredRig("Key Reader (nothing to strand)", activeState);
    auto bothModes = measuredRig("Key Reader (both modes activate)", bothModesState);

    const auto entries = host.plugin->getPINList(*rig.session);
    const auto keys = host.plugin->readKeys(*rig.session);
    const auto controlEntries = host.plugin->getPINList(*control.session);
    const auto bothModesEntries = host.plugin->getPINList(*bothModes.session);
    const auto bothModesKeys = host.plugin->readKeys(*bothModes.session);
    const auto* pin = entryOf(entries, kSignaturePinId);
    const auto* controlPin = entryOf(controlEntries, kSignaturePinId);

    ASSERT_NE(pin, nullptr);
    EXPECT_EQ(pin->state, PinState::Transport);
    EXPECT_FALSE(pin->activatable);
    EXPECT_FALSE(pin->canChange);
    // The key's PIN in normal mode does not activate it.
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_TRUE(key->activationPending);
    EXPECT_FALSE(key->activatable);
    // The same card with the key already active: there is nothing to lose, and the way out is offered.
    ASSERT_NE(controlPin, nullptr);
    EXPECT_EQ(controlPin->state, PinState::Transport);
    EXPECT_TRUE(controlPin->activatable);
    EXPECT_TRUE(controlPin->canChange);
    // A key the normal mode activates as well loses nothing when the PIN leaves transport mode.
    const auto* bothModesPin = entryOf(bothModesEntries, kSignaturePinId);
    const auto* bothModesKey = keyOf(bothModesKeys, signatureKey().id);
    ASSERT_NE(bothModesPin, nullptr);
    ASSERT_NE(bothModesKey, nullptr);
    EXPECT_TRUE(bothModesPin->activatable);
    EXPECT_TRUE(bothModesPin->canChange);
    EXPECT_TRUE(bothModesKey->activationPending);
    EXPECT_TRUE(bothModesKey->activatable);
}

// A key whose activation condition is not understood takes nothing from its PIN: leaving transport mode does
// not remove an authentication nobody knows of.
TEST(Pkcs15KeyState, KeyWithUnresolvedActivationDoesNotBlockThePin)
{
    // An identifier nobody grants and no object defines.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredCardWithKeys();
        state.setAcl(kSignatureDf, kSignatureKeyRef, signatureKeyRuleActivatedBy(state, 0x15));
        auto rig = measuredRig("Key Reader (unresolved)", state);

        const auto entries = host.plugin->getPINList(*rig.session);
        const auto keys = host.plugin->readKeys(*rig.session);
        const auto* pin = entryOf(entries, kSignaturePinId);

        ASSERT_NE(pin, nullptr);
        EXPECT_EQ(pin->state, PinState::Transport);
        EXPECT_TRUE(pin->activatable);
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        EXPECT_TRUE(key->activationPending);
        EXPECT_FALSE(key->activatable);
    }
    // The transport identifier, with the search for the object that may define it cut short by an object the
    // card does not show: whether the normal mode is granted it too is then not known.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredCardWithKeys();
        state.setAcl(kSignatureDf, kSignatureKeyRef, signatureKeyRuleActivatedBy(state, 0x2C));
        state.removeAuthState(kSignatureDf, 0x2C);
        state.closeObject(kSignatureDf, 0x02);
        auto rig = measuredRig("Key Reader (search cut)", state);

        const auto entries = host.plugin->getPINList(*rig.session);
        const auto keys = host.plugin->readKeys(*rig.session);
        const auto* pin = entryOf(entries, kSignaturePinId);

        ASSERT_NE(pin, nullptr);
        EXPECT_EQ(pin->state, PinState::Transport);
        EXPECT_TRUE(pin->activatable);
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        EXPECT_FALSE(key->activatable);
    }
}

// A key that names a PIN whose object is not active has no PIN the holder could present.
TEST(Pkcs15KeyState, KeyOfAnInactivePinIsUnprotected)
{
    for (const std::uint8_t lifeCycle : {0x03, 0x04, 0x0F}) {
        SCOPED_TRACE(static_cast<unsigned>(lifeCycle));
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredCardWithKeys();
        state.setPinLcs(kSignaturePinRef, lifeCycle);
        auto rig = measuredRig("Key Reader (inactive PIN)", state);

        const auto keys = host.plugin->readKeys(*rig.session);

        ASSERT_EQ(keys.size(), 2u);
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        EXPECT_EQ(key->protection, KeyProtection::Unknown);
        EXPECT_FALSE(key->pin.has_value());
        EXPECT_FALSE(key->canSign);
        EXPECT_FALSE(key->canDecipher);
        EXPECT_FALSE(key->canDerive);
        EXPECT_FALSE(key->canSignPss);
        EXPECT_FALSE(key->activatable);
        // The other key's PIN is active: nothing changes for it.
        const auto* other = keyOf(keys, authenticationKey().id);
        ASSERT_NE(other, nullptr);
        EXPECT_EQ(other->protection, KeyProtection::Pin);
        EXPECT_EQ(other->pin, kUserPinId);
    }
}

// The same refusal a key that names no PIN of the card gets: before the PIN is presented, with nothing but
// reads on the card.
TEST(Pkcs15KeyState, SignRefusesAKeyWhoseContainerIsNotActive)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeysOutOfTransport();
    state.setPinLcs(kSignaturePinRef, 0x03);
    auto rig = measuredRig("Key Reader (sign, inactive PIN)", state);
    ASSERT_TRUE(host.plugin->depositPin(*rig.session, kSignaturePinId, kSignaturePinValue));

    const auto result = host.plugin->sign(*rig.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);

    // The outcome of Pkcs15SignByKeyId.KeyWithUnknownProtectionIsRefusedBeforeAnyApdu, for the same reason.
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty()) << "the PIN of a container that is not active "
                                                                     "was presented, or the key was used";
}

// While the key table is built, the card does not answer once for the object of a PIN a key names. Whether that
// PIN is active is then not known, so the table of that call is not the session's: the next call builds it
// again, and only that one is kept.
TEST(Pkcs15KeyState, TableBuiltWithoutAPinsAnswerIsNotKept)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeys();
    state.setPinLcs(kSignaturePinRef, 0x03);
    auto rig = measuredRig("Key Reader (PIN not answered once)", state);
    const auto refused = std::make_shared<bool>(false);
    answerInstead(rig, [refused](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (isControlQuery(cmd) && cmd.data[6] == kSignaturePinObject && !*refused) {
            *refused = true;
            return APDUResponse{{}, 0x6F, 0x00};
        }
        return std::nullopt;
    });
    const auto& log = rig.card->log;

    const auto first = host.plugin->readKeys(*rig.session);
    ASSERT_TRUE(*refused);
    ASSERT_EQ(first.size(), 2u);

    std::size_t mark = log.size();
    const auto second = host.plugin->readKeys(*rig.session);

    EXPECT_GT(readBinaryCount(log, mark), 0u) << "the table built without the PIN's answer was kept";
    const auto* key = keyOf(second, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->protection, KeyProtection::Unknown);
    EXPECT_FALSE(key->pin.has_value());

    // The table built with every answer is the session's.
    mark = log.size();
    const auto third = host.plugin->readKeys(*rig.session);
    EXPECT_EQ(readBinaryCount(log, mark), 0u);
    const auto* kept = keyOf(third, signatureKey().id);
    ASSERT_NE(kept, nullptr);
    EXPECT_EQ(kept->protection, KeyProtection::Unknown);
    EXPECT_TRUE(commandsOtherThanReads(log, 0).empty());
}

// Signing does not ask for the key's state: a deactivated key is tried like any other, and the outcome is the
// card's. Neither with the session's key table at hand nor while building it.
TEST(Pkcs15KeyState, SignDoesNotReadKeyState)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    const auto state = measuredCardWithKeysOutOfTransport();
    ASSERT_EQ(measuredCardWithKeysOutOfTransport().key(kSignatureKeyRef).lifeCycle, 0x04);
    const auto presented = [](const Log& log, std::size_t mark) {
        return std::any_of(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(),
                           [](const APDUCommand& c) { return c.ins == 0x20 && !c.data.empty(); });
    };

    // With the key table at hand: no object is asked for at all.
    auto known = measuredRig("Key Reader (sign, table kept)", state);
    ASSERT_EQ(host.plugin->readKeys(*known.session).size(), 2u);
    ASSERT_TRUE(host.plugin->depositPin(*known.session, kSignaturePinId, kSignaturePinValue));
    const std::size_t mark = known.card->log.size();

    const auto first = host.plugin->sign(*known.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);

    EXPECT_TRUE(objectQueries(known.card->log, mark).empty());
    EXPECT_TRUE(presented(known.card->log, mark)) << "the request did not reach the card";
    // The scripted card has no signature command: what it answered is what leaves.
    EXPECT_EQ(first.outcome, SignResultOutcome::PluginError);

    // While the table is built: the PINs' objects are asked for, the key's is not.
    auto fresh = measuredRig("Key Reader (sign, table built)", state);
    ASSERT_TRUE(host.plugin->depositPin(*fresh.session, kSignaturePinId, kSignaturePinValue));

    const auto second = host.plugin->sign(*fresh.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);

    for (const auto& q : objectQueries(fresh.card->log)) {
        EXPECT_FALSE(q.df == kSignatureDf && q.object == kSignatureKeyRef) << q;
        EXPECT_FALSE(q.df == kApplicationDf && q.object == kAuthenticationKeyRef) << q;
    }
    EXPECT_TRUE(presented(fresh.card->log, 0)) << "the request did not reach the card";
    EXPECT_EQ(second.outcome, SignResultOutcome::PluginError);
}

// The first call could not confirm the card's family -- the card did not answer that once -- and built the key
// table as for a card of no family. The table stays as built while that lasts; the call in which the family
// is confirmed builds it again, once, and the key of the PIN that is not active loses its PIN.
TEST(Pkcs15KeyState, TableIsRebuiltOnceConfirmationSucceeds)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeys();
    state.setPinLcs(kSignaturePinRef, 0x03);
    const auto refusing = std::make_shared<bool>(true);
    auto rig = rigRefusingGetData("Key Reader (late confirmation)", state, refusing);
    const auto& log = rig.card->log;

    const auto unconfirmed = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(unconfirmed.size(), 2u);
    const auto* asWithoutARow = keyOf(unconfirmed, signatureKey().id);
    ASSERT_NE(asWithoutARow, nullptr);
    EXPECT_EQ(asWithoutARow->protection, KeyProtection::Pin);
    EXPECT_EQ(asWithoutARow->pin, kSignaturePinId);
    EXPECT_FALSE(asWithoutARow->activationPending);
    EXPECT_GT(readBinaryCount(log, 0), 0u);

    // Still not confirmed: the table is the one that was kept. Nothing is read again; all the card is asked
    // is, once more, whether it is of the family.
    std::size_t mark = log.size();
    const auto stillUnconfirmed = host.plugin->readKeys(*rig.session);
    ASSERT_EQ(stillUnconfirmed.size(), 2u);
    EXPECT_EQ(readBinaryCount(log, mark), 0u);
    EXPECT_GT(getDataCount(Log(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end())), 0u);
    for (std::size_t i = mark; i < log.size(); ++i)
        EXPECT_TRUE(log[i].ins == 0xA4 || log[i].ins == 0xCB) << "command " << i;
    const auto* kept = keyOf(stillUnconfirmed, signatureKey().id);
    ASSERT_NE(kept, nullptr);
    EXPECT_EQ(kept->protection, KeyProtection::Pin);

    // The card answers: this call confirms the family and already returns the table built anew.
    *refusing = false;
    mark = log.size();
    const auto confirmed = host.plugin->readKeys(*rig.session);
    ASSERT_EQ(confirmed.size(), 2u);
    const auto* rebuilt = keyOf(confirmed, signatureKey().id);
    ASSERT_NE(rebuilt, nullptr);
    EXPECT_EQ(rebuilt->protection, KeyProtection::Unknown);
    EXPECT_FALSE(rebuilt->pin.has_value());
    EXPECT_FALSE(rebuilt->canSign);
    EXPECT_GT(readBinaryCount(log, mark), 0u);

    // Built anew once: the call after it reads no file again.
    mark = log.size();
    const auto after = host.plugin->readKeys(*rig.session);
    ASSERT_EQ(after.size(), 2u);
    EXPECT_EQ(readBinaryCount(log, mark), 0u);
    const auto* stillRebuilt = keyOf(after, signatureKey().id);
    ASSERT_NE(stillRebuilt, nullptr);
    EXPECT_EQ(stillRebuilt->protection, KeyProtection::Unknown);
    EXPECT_TRUE(commandsOtherThanReads(log, 0).empty());
}

// The family is confirmed by another call than the one that built the table. Signing then works with the table
// built anew: the key of the PIN that is not active is refused, and its PIN is not presented.
TEST(Pkcs15KeyState, SignAfterLateConfirmationRefusesTheInactiveContainersKey)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeysOutOfTransport();
    state.setPinLcs(kSignaturePinRef, 0x03);
    const auto refusing = std::make_shared<bool>(true);
    auto rig = rigRefusingGetData("Key Reader (late confirmation, sign)", state, refusing);

    const auto unconfirmed = host.plugin->readKeys(*rig.session);
    const auto* asWithoutARow = keyOf(unconfirmed, signatureKey().id);
    ASSERT_NE(asWithoutARow, nullptr);
    ASSERT_EQ(asWithoutARow->protection, KeyProtection::Pin);

    *refusing = false;
    const auto entries = host.plugin->getPINList(*rig.session);
    EXPECT_EQ(entries.size(), 3u);
    EXPECT_EQ(entryOf(entries, kSignaturePinId), nullptr);
    ASSERT_TRUE(host.plugin->depositPin(*rig.session, kSignaturePinId, kSignaturePinValue));
    const std::size_t mark = rig.card->log.size();

    const auto result = host.plugin->sign(*rig.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty()) << "the PIN of a container that is not "
                                                                        "active was presented, or the key was used";
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// The family is confirmed by a call that has no use for the key table, so the table the session holds is still
// the one built for a card of no family. Signing does not take it: it builds the table again and refuses the
// key of the PIN that is not active.
TEST(Pkcs15KeyState, SignAfterConfirmationByACallWithoutTheTableBuildsItAgain)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredCardWithKeysOutOfTransport();
    state.setPinLcs(kSignaturePinRef, 0x03);
    const auto refusing = std::make_shared<bool>(true);
    auto rig = rigRefusingGetData("Key Reader (confirmed without the table)", state, refusing);

    const auto unconfirmed = host.plugin->readKeys(*rig.session);
    const auto* asWithoutARow = keyOf(unconfirmed, signatureKey().id);
    ASSERT_NE(asWithoutARow, nullptr);
    ASSERT_EQ(asWithoutARow->protection, KeyProtection::Pin);

    *refusing = false;
    std::size_t mark = rig.card->log.size();
    const auto unblock =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kOtherValue);
    EXPECT_EQ(unblock.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(readBinaryCount(rig.card->log, mark), 0u) << "the call that confirmed the family read the table's files";
    ASSERT_TRUE(host.plugin->depositPin(*rig.session, kSignaturePinId, kSignaturePinValue));
    mark = rig.card->log.size();

    const auto result = host.plugin->sign(*rig.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_GT(readBinaryCount(rig.card->log, mark), 0u) << "the table was not built again";
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty()) << "the PIN of a container that is not active "
                                                                     "was presented, or the key was used";

    // Built again once: the next request is refused from the table at hand, without the card.
    mark = rig.card->log.size();
    const auto again = host.plugin->sign(*rig.session, signatureKey().id, kDigest, SignMechanism::ECDSA_SHA384);
    EXPECT_EQ(again.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(rig.card->log.size(), mark);
}

// Under secure messaging nothing confirms the family, so the key table is kept as it always was: all the second
// call sends is the selection of the application its channel is acquired with. No file is read again, and no
// object is asked for.
TEST(Pkcs15KeyState, RepeatedReadKeysUnderSecureMessagingReadsNothingAgain)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = underSecureMessaging(measuredRig("Key Reader (secure messaging, repeated)", measuredCardWithKeys()),
                                    *host.plugin);

    const auto first = host.plugin->readKeys(*rig.session);
    ASSERT_EQ(first.size(), 2u);
    const std::size_t mark = rig.card->log.size();

    const auto second = host.plugin->readKeys(*rig.session);

    ASSERT_EQ(second.size(), 2u);
    APDUCommand selectApplication;
    selectApplication.cla = 0x00;
    selectApplication.ins = 0xA4;
    selectApplication.p1 = 0x04;
    selectApplication.p2 = 0x0C;
    selectApplication.data = {0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
    selectApplication.hasLe = false;
    expectSameCommands(Log(rig.card->log.begin() + static_cast<std::ptrdiff_t>(mark), rig.card->log.end()),
                       Log{selectApplication});
    EXPECT_TRUE(first[0] == second[0] && first[1] == second[1]);
}

// ---------------------------------------------------------------------------
// What reading the card's own objects costs: the SELECTs on the way to them.
// ---------------------------------------------------------------------------

namespace {

// The commands of a log that are about the card's own objects: the object queries, and the SELECTs that stand
// before each of them with no other command in between. A SELECT on the way to a file that is read is not among
// them.
//
// What this drops, and a test that needs it must count for itself: the SELECTs whose next command that is no
// SELECT is not an object query (those before a READ BINARY, for one), and the SELECTs at the end of the log
// with no command after them; every command that is neither a SELECT nor an object query; and whether a SELECT
// succeeded. A SELECT that is not by AID and carries anything but a two-byte file identifier -- one by path --
// is taken for such another command: it is not counted, and the SELECTs before it are dropped with it.
struct ObjectReadCommands
{
    std::size_t applicationSelects = 0;
    std::vector<std::uint16_t> fileSelects; // in the order they were sent
    std::size_t queries = 0;

    [[nodiscard]] std::size_t selectsOf(std::uint16_t fid) const
    {
        return static_cast<std::size_t>(std::count(fileSelects.begin(), fileSelects.end(), fid));
    }
};

ObjectReadCommands objectReadCommands(const Log& log, std::size_t mark = 0)
{
    ObjectReadCommands out;
    std::size_t applicationSelectsBefore = 0;
    std::vector<std::uint16_t> fileSelectsBefore;
    for (std::size_t i = mark; i < log.size(); ++i) {
        const auto& cmd = log[i];
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) {
            ++applicationSelectsBefore;
        } else if (cmd.ins == 0xA4 && cmd.data.size() == 2) {
            fileSelectsBefore.push_back(static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]));
        } else {
            if (cmd.ins == 0xCB) {
                ++out.queries;
                out.applicationSelects += applicationSelectsBefore;
                out.fileSelects.insert(out.fileSelects.end(), fileSelectsBefore.begin(), fileSelectsBefore.end());
            }
            applicationSelectsBefore = 0;
            fileSelectsBefore.clear();
        }
    }
    return out;
}

} // namespace

// The first listing of a session reads the card's own objects in two runs, and in each the application is
// selected once and a DF only when it is not the one the run's last SELECT left current.
//
// The first run confirms the family row: the user PIN's control part, in the root.
//   application, 3F00, query
// The second reads the state, with nothing else sent in between, in the directories' order:
//   application, 3F00    user PIN: control, usage                          (root)
//   0DF5                 signature PIN: control, usage                     (below the root, which is current)
//   3F00                 unblocking PIN: control, usage                    (root)
//   0DF5                 signature key: control
//   3F00, 5015           authentication key: control                       (not below the signature DF)
//   3F00                 search, own numbers: 13                           (root)
//   0DF5                 search, own numbers: 2C, 29, 22; then the DF asked through, 01 to 1F without 12
//   3F00                 search, the root asked through: 01, which it holds and does not show
// The search has three questions in the signature DF -- two from the signature PIN's conditions, one from the
// key that waits for its PIN -- and one in the root. Two of the three stay open after their own numbers, more
// than the root has, so that DF is asked through first, and to its end, one of the two having no object. It is
// the DF the own numbers were asked in last: nothing is selected between them and the pass.
//
// So: the application twice; 3F00 once for the confirmation and five times for the state; 0DF5 three times;
// 5015 once; and 1 + 6 + 2 + 1 + 3 + 30 + 1 = 44 queries. In the state run every query but one names an object
// and a part no other names: the unblocking PIN's number is asked for twice, once for the PIN and once by the
// search, as the own number of the identifier that PIN's condition carries.
//
// Building the key table in the same call asks for no PIN object again: which PINs are active is in the
// objects just read.
TEST(Pkcs15ObjectReadCost, FirstListingSelectsEachDfOnlyWhenItIsNotCurrent)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (first listing cost)");

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    const auto sent = objectReadCommands(rig.card->log);
    EXPECT_EQ(sent.applicationSelects, 2u);
    EXPECT_EQ(sent.selectsOf(kMf), 6u);
    EXPECT_EQ(sent.selectsOf(kSignatureDf), 3u);
    EXPECT_EQ(sent.selectsOf(kApplicationDf), 1u);
    EXPECT_EQ(sent.fileSelects.size(), 10u) << "a SELECT of something that is none of the three DFs";
    EXPECT_EQ(sent.queries, 44u);

    auto expected = std::vector<ObjectQuery>{{kMf, false, kUserPinObject}};
    const auto state = listingReads();
    expected.insert(expected.end(), state.begin(), state.end());
    for (const ObjectQuery& ownNumber :
         {ObjectQuery{kMf, false, 0x13}, ObjectQuery{kSignatureDf, false, 0x2C}, ObjectQuery{kSignatureDf, false, 0x29},
          ObjectQuery{kSignatureDf, false, 0x22}})
        expected.push_back(ownNumber);
    for (std::uint8_t number = 0x01; number <= 0x1F; ++number) {
        if (number != kSignaturePinObject)
            expected.push_back({kSignatureDf, false, number});
    }
    expected.push_back({kMf, false, 0x01});
    const auto queries = objectQueries(rig.card->log);
    ASSERT_EQ(queries.size(), expected.size());
    for (std::size_t i = 0; i < queries.size(); ++i)
        EXPECT_EQ(queries[i], expected[i]) << "query " << i;
}

// A listing of a session that has confirmed its row and searched is one run: the application once, and the
// five objects in the directories' order -- root, signature DF, root, signature DF, application DF. The other
// selection of the application is the one the call's channel is acquired with, as on every card: no other
// command follows it before the run begins, so it is counted here.
TEST(Pkcs15ObjectReadCost, LaterListingIsOneRun)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (later listing cost)");
    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);
    const std::size_t mark = rig.card->log.size();

    ASSERT_EQ(host.plugin->getPINList(*rig.session).size(), 4u);

    const auto sent = objectReadCommands(rig.card->log, mark);
    EXPECT_EQ(sent.applicationSelects, 2u);
    EXPECT_EQ(sent.fileSelects,
              (std::vector<std::uint16_t>{kMf, kSignatureDf, kMf, kSignatureDf, kMf, kApplicationDf}));
    EXPECT_EQ(objectQueries(rig.card->log, mark), listingReads());
}

// Reading the keys is the same run, and a table built in that call asks for no PIN object of its own.
TEST(Pkcs15ObjectReadCost, FirstReadKeysReadsEachPinObjectOnce)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Measured Reader (first key read cost)", measuredCardWithKeys());

    ASSERT_EQ(host.plugin->readKeys(*rig.session).size(), 2u);

    const auto queries = objectQueries(rig.card->log);
    // Once to confirm the row and once for the state; the signature PIN, which the confirmation does not ask
    // for, once.
    EXPECT_EQ(countOf(queries, {kMf, false, kUserPinObject}), 2u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, kSignaturePinObject}), 1u);
    EXPECT_EQ(objectReadCommands(rig.card->log).applicationSelects, 2u);
}

// ---------------------------------------------------------------------------
// The DF a run of object reads keeps current.
// ---------------------------------------------------------------------------

namespace {

// The SELECTs of @p log from @p mark on, in order: 0 for the application, the identifier for a file.
std::vector<std::uint16_t> selectsFrom(const Log& log, std::size_t mark)
{
    std::vector<std::uint16_t> out;
    for (std::size_t i = mark; i < log.size(); ++i) {
        const auto& cmd = log[i];
        if (cmd.ins != 0xA4)
            continue;
        out.push_back(cmd.p1 == 0x04 || cmd.data.size() != 2
                          ? std::uint16_t{0}
                          : static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]));
    }
    return out;
}

constexpr std::uint16_t kApplication = 0;

} // namespace

// Without one, every read selects the application and the whole path, as it always has.
TEST(Pkcs15CurrentDf, ReadWithoutOneSelectsEverythingEveryTime)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    ASSERT_TRUE(card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf).has_value());
    ASSERT_TRUE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf).has_value());

    EXPECT_EQ(selectsFrom(rig.log(), 0),
              (std::vector<std::uint16_t>{kApplication, kMf, kSignatureDf, kApplication, kMf, kSignatureDf}));
}

TEST(Pkcs15CurrentDf, SecondObjectOfTheSameDfSelectsNothing)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::PKCS15Card::CurrentDf current;

    const auto pin = card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf, &current);
    const std::size_t mark = rig.log().size();
    const auto key = card.readKeyObject(kSignatureKeyRef, kInSignatureDf, &current);

    ASSERT_TRUE(pin.has_value());
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(selectsFrom(rig.log(), 0), (std::vector<std::uint16_t>{kApplication, kMf, kSignatureDf}));
    EXPECT_TRUE(selectsFrom(rig.log(), mark).empty());
    EXPECT_EQ(current, kInSignatureDf);
    // What is read is what a read that selects everything gives.
    SdoReaderRig plain;
    pkcs15::PKCS15Card plainCard(plain.channel);
    const auto plainKey = plainCard.readKeyObject(kSignatureKeyRef, kInSignatureDf);
    ASSERT_TRUE(plainKey.has_value());
    expectSameObject(*key, *plainKey);
    EXPECT_EQ(key->lifeCycle, plainKey->lifeCycle);
}

// From the root down only the DF is selected; to a DF that is not below the current one, the path from the root.
// The application is selected once.
TEST(Pkcs15CurrentDf, OnlyTheMissingPartOfThePathIsSelected)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::PKCS15Card::CurrentDf current;

    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());
    EXPECT_EQ(selectsFrom(rig.log(), 0), (std::vector<std::uint16_t>{kApplication, kMf}));

    std::size_t mark = rig.log().size();
    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kSignaturePinRef), kInSignatureDf, &current).has_value());
    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kSignatureDf}));

    mark = rig.log().size();
    ASSERT_TRUE(card.readKeyObject(0x47, kInApplicationDf, &current).has_value());
    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kMf, kApplicationDf}));

    mark = rig.log().size();
    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());
    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kMf}));
    EXPECT_EQ(current, kInMf);
}

// An object query the card refuses changes nothing about what is current.
TEST(Pkcs15CurrentDf, RefusedQueryKeepsIt)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::PKCS15Card::CurrentDf current;

    EXPECT_FALSE(card.readKeyObject(0x30, kInSignatureDf, &current).has_value()); // no such object
    const std::size_t mark = rig.log().size();
    ASSERT_TRUE(card.readKeyObject(kSignatureKeyRef, kInSignatureDf, &current).has_value());

    EXPECT_EQ(getDataCount(rig.log()), 2u);
    EXPECT_TRUE(selectsFrom(rig.log(), mark).empty());
}

// A DF that did not select leaves nothing known: the next read starts from the application again.
TEST(Pkcs15CurrentDf, DfThatDoesNotSelectForgetsIt)
{
    const Bytes noSuchDf = {0x0D, 0xF6};
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::PKCS15Card::CurrentDf current;
    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());

    EXPECT_FALSE(card.readKeyObject(kSignatureKeyRef, noSuchDf, &current).has_value());
    EXPECT_FALSE(current.has_value());
    const std::size_t mark = rig.log().size();
    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());

    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kApplication, kMf}));
}

// An exchange that fails leaves nothing known, whichever command it was: a query, or a SELECT on the way.
TEST(Pkcs15CurrentDf, FailedExchangeForgetsIt)
{
    for (const std::uint8_t failing : {std::uint8_t{0xCB}, std::uint8_t{0xA4}}) {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::PKCS15Card::CurrentDf current;
        ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());
        ASSERT_EQ(current, kInMf);
        bool fail = true;
        rig.answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (fail && cmd.ins == failing)
                throw std::runtime_error("the reader stopped answering");
            return std::nullopt;
        };

        EXPECT_THROW(static_cast<void>(card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf, &current)),
                     std::runtime_error);
        EXPECT_FALSE(current.has_value()) << "after a failed " << static_cast<unsigned>(failing);

        fail = false;
        const std::size_t mark = rig.log().size();
        ASSERT_TRUE(card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf, &current).has_value());
        EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kApplication, kMf, kSignatureDf}));
    }
}

// The search enters a DF that is current without a SELECT, asks what it asks without one, and leaves behind the
// DF it asked last.
TEST(Pkcs15CurrentDf, SearchSelectsOnlyWhenTheDfChanges)
{
    const std::vector<Question> questions = {
        {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};
    SdoReaderRig plain;
    pkcs15::PKCS15Card plainCard(plain.channel);
    pkcs15::SdoSearchMemory plainMemory;
    const auto plainAnswers = plainCard.authStatesFor(questions, heldOnTheMeasuredCard, plainMemory);

    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    pkcs15::PKCS15Card::CurrentDf current;
    ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());
    const std::size_t mark = rig.log().size();

    const auto answers =
        card.authStatesFor(questions, heldOnTheMeasuredCard, memory, pkcs15::PKCS15Card::steadyNow, &current);

    // Own numbers in the root, which is current; then the signature DF, its own numbers and the pass through it;
    // then the root again, for its pass.
    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kSignatureDf, kMf}));
    EXPECT_EQ(current, kInMf);
    // The same queries in the same order, and the same answers, as a search that selects everything.
    EXPECT_EQ(objectQueries(rig.log(), mark), objectQueries(plain.log()));
    ASSERT_EQ(answers.size(), plainAnswers.size());
    for (std::size_t i = 0; i < answers.size(); ++i) {
        EXPECT_EQ(answers[i].kind, plainAnswers[i].kind) << "question " << i;
        EXPECT_EQ(answers[i].object.has_value(), plainAnswers[i].object.has_value()) << "question " << i;
    }
    EXPECT_EQ(memory.authStates.size(), plainMemory.authStates.size());
}

namespace {

// Every command of @p log as it went on the wire, in upper-case hex.
std::vector<std::string> wireOf(const Log& log)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::vector<std::string> out;
    for (const auto& cmd : log) {
        std::string hex;
        for (const auto byte : cmd.toBytes()) {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0F]);
        }
        out.push_back(std::move(hex));
    }
    return out;
}

// What one question of a search came to, as the test records it.
struct RecordedOutcome
{
    Kind kind;
    std::optional<std::uint8_t> definedBy; ///< Found only: the identifier the object defines.

    bool operator==(const RecordedOutcome&) const = default;
};

std::vector<RecordedOutcome> outcomesOf(std::span<const pkcs15::SdoSearchOutcome> answers)
{
    std::vector<RecordedOutcome> out;
    for (const auto& answer : answers)
        out.push_back({answer.kind, answer.object ? answer.object->authId : std::nullopt});
    return out;
}

// The questions of one listing and the key of the measured card, the root's named twice.
const std::vector<Question> kRecordedQuestions = {
    {kInMf, 0x13}, {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};

// Recorded from a run of the search before its first phase was taken out of PKCS15Card into functions of its own,
// over the same card and clock: every command in order, the outcome of each question and the time charged. They
// are the record, not derived from a rule, and are not to be edited to make the search pass.
// The questions of the listing and the key of the measured card, at its pace.
const std::vector<std::string> kRecordedSearchListing = {
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF801302628000",
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00A40000020DF500",
    "00CB3FFF0A4D087006BF802C02628000",
    "00CB3FFF0A4D087006BF802902628000",
    "00CB3FFF0A4D087006BF802202628000",
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00A40000020DF500",
    "00CB3FFF0A4D087006BF800102628000",
    "00CB3FFF0A4D087006BF800202628000",
    "00CB3FFF0A4D087006BF800302628000",
    "00CB3FFF0A4D087006BF800402628000",
    "00CB3FFF0A4D087006BF800502628000",
    "00CB3FFF0A4D087006BF800602628000",
    "00CB3FFF0A4D087006BF800702628000",
    "00CB3FFF0A4D087006BF800802628000",
    "00CB3FFF0A4D087006BF800902628000",
    "00CB3FFF0A4D087006BF800A02628000",
    "00CB3FFF0A4D087006BF800B02628000",
    "00CB3FFF0A4D087006BF800C02628000",
    "00CB3FFF0A4D087006BF800D02628000",
    "00CB3FFF0A4D087006BF800E02628000",
    "00CB3FFF0A4D087006BF800F02628000",
    "00CB3FFF0A4D087006BF801002628000",
    "00CB3FFF0A4D087006BF801102628000",
    "00CB3FFF0A4D087006BF801302628000",
    "00CB3FFF0A4D087006BF801402628000",
    "00CB3FFF0A4D087006BF801502628000",
    "00CB3FFF0A4D087006BF801602628000",
    "00CB3FFF0A4D087006BF801702628000",
    "00CB3FFF0A4D087006BF801802628000",
    "00CB3FFF0A4D087006BF801902628000",
    "00CB3FFF0A4D087006BF801A02628000",
    "00CB3FFF0A4D087006BF801B02628000",
    "00CB3FFF0A4D087006BF801C02628000",
    "00CB3FFF0A4D087006BF801D02628000",
    "00CB3FFF0A4D087006BF801E02628000",
    "00CB3FFF0A4D087006BF801F02628000",
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF800102628000",
};
const std::vector<RecordedOutcome> kRecordedOutcomesListing = {{Kind::Unresolved, std::nullopt},
                                                               {Kind::Unresolved, std::nullopt},
                                                               {Kind::Found, 0x2C},
                                                               {Kind::Found, 0x29},
                                                               {Kind::Absent, std::nullopt}};
constexpr std::chrono::milliseconds kRecordedSpentListing{2975};

// The same, with the signature DF refusing its number 29 (6982).
const std::vector<std::string> kRecordedSearchRefused = {
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF801302628000",
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00A40000020DF500",
    "00CB3FFF0A4D087006BF802C02628000",
    "00CB3FFF0A4D087006BF802902628000",
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF800102628000",
};
const std::vector<RecordedOutcome> kRecordedOutcomesRefused = {{Kind::Unresolved, std::nullopt},
                                                               {Kind::Unresolved, std::nullopt},
                                                               {Kind::Unresolved, std::nullopt},
                                                               {Kind::Unresolved, std::nullopt},
                                                               {Kind::Unresolved, std::nullopt}};
constexpr std::chrono::milliseconds kRecordedSpentRefused{340};

// The questions of the current-DF search, after the user PIN was read in the root, which stays current.
const std::vector<std::string> kRecordedSearchFromCurrentDf = {
    "00A4040C0CA000000063504B43532D3135",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF800602628000",
    "00CB3FFF0A4D087006BF801302628000",
    "00A40000020DF500",
    "00CB3FFF0A4D087006BF802C02628000",
    "00CB3FFF0A4D087006BF802902628000",
    "00CB3FFF0A4D087006BF802202628000",
    "00CB3FFF0A4D087006BF800102628000",
    "00CB3FFF0A4D087006BF800202628000",
    "00CB3FFF0A4D087006BF800302628000",
    "00CB3FFF0A4D087006BF800402628000",
    "00CB3FFF0A4D087006BF800502628000",
    "00CB3FFF0A4D087006BF800602628000",
    "00CB3FFF0A4D087006BF800702628000",
    "00CB3FFF0A4D087006BF800802628000",
    "00CB3FFF0A4D087006BF800902628000",
    "00CB3FFF0A4D087006BF800A02628000",
    "00CB3FFF0A4D087006BF800B02628000",
    "00CB3FFF0A4D087006BF800C02628000",
    "00CB3FFF0A4D087006BF800D02628000",
    "00CB3FFF0A4D087006BF800E02628000",
    "00CB3FFF0A4D087006BF800F02628000",
    "00CB3FFF0A4D087006BF801002628000",
    "00CB3FFF0A4D087006BF801102628000",
    "00CB3FFF0A4D087006BF801302628000",
    "00CB3FFF0A4D087006BF801402628000",
    "00CB3FFF0A4D087006BF801502628000",
    "00CB3FFF0A4D087006BF801602628000",
    "00CB3FFF0A4D087006BF801702628000",
    "00CB3FFF0A4D087006BF801802628000",
    "00CB3FFF0A4D087006BF801902628000",
    "00CB3FFF0A4D087006BF801A02628000",
    "00CB3FFF0A4D087006BF801B02628000",
    "00CB3FFF0A4D087006BF801C02628000",
    "00CB3FFF0A4D087006BF801D02628000",
    "00CB3FFF0A4D087006BF801E02628000",
    "00CB3FFF0A4D087006BF801F02628000",
    "00A40000023F0000",
    "00CB3FFF0A4D087006BF800102628000",
};
const std::vector<RecordedOutcome> kRecordedOutcomesFromCurrentDf = {
    {Kind::Unresolved, std::nullopt}, {Kind::Found, 0x2C}, {Kind::Found, 0x29}, {Kind::Absent, std::nullopt}};
constexpr std::chrono::milliseconds kRecordedSpentFromCurrentDf{2975};

} // namespace

// The search sends what it sent before its first phase became functions of the pkcs15 library, command for
// command, and comes to the same outcome for every question: the questions of a listing, the same with a refusal in
// the signature DF, and a search that starts in a DF that is current.
TEST(Pkcs15SdoRead, TheSearchSendsTheRecordedCommands)
{
    using namespace std::chrono_literals;
    const std::chrono::steady_clock::time_point start{1h};
    {
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;
        const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
        const auto answers = card.authStatesFor(kRecordedQuestions, heldOnTheMeasuredCard, memory, clock);
        EXPECT_EQ(wireOf(rig.log()), kRecordedSearchListing);
        EXPECT_EQ(outcomesOf(answers), kRecordedOutcomesListing);
        EXPECT_EQ(memory.spent, kRecordedSpentListing);
    }
    {
        SdoReaderRig rig;
        rig.answerInstead = [&rig](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (isControlQuery(cmd) && cmd.data[6] == 0x29 && rig.card.currentDf() == kSignatureDf)
                return APDUResponse{{}, 0x69, 0x82};
            return std::nullopt;
        };
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;
        const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
        const auto answers = card.authStatesFor(kRecordedQuestions, heldOnTheMeasuredCard, memory, clock);
        EXPECT_EQ(wireOf(rig.log()), kRecordedSearchRefused);
        EXPECT_EQ(outcomesOf(answers), kRecordedOutcomesRefused);
        EXPECT_EQ(memory.spent, kRecordedSpentRefused);
    }
    {
        const std::vector<Question> questions = {
            {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};
        SdoReaderRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        pkcs15::SdoSearchMemory memory;
        pkcs15::PKCS15Card::CurrentDf current;
        ASSERT_TRUE(card.readPinObjectControl(pinNamed(kUserPinRef), kInMf, &current).has_value());
        const pkcs15::PKCS15Card::SearchClock clock = [&] { return start + 85ms * getDataCount(rig.log()); };
        const auto answers = card.authStatesFor(questions, heldOnTheMeasuredCard, memory, clock, &current);
        EXPECT_EQ(wireOf(rig.log()), kRecordedSearchFromCurrentDf);
        EXPECT_EQ(outcomesOf(answers), kRecordedOutcomesFromCurrentDf);
        EXPECT_EQ(memory.spent, kRecordedSpentFromCurrentDf);
        EXPECT_EQ(current, kInMf);
    }
}

// ---------------------------------------------------------------------------
// A card that is reset in the middle of a run of object reads.
// ---------------------------------------------------------------------------

namespace {

// The card is reset while the object query numbered @p at, counted from 1 over the rig's log, is on its way: the
// root is current afterwards and no application is selected. The reads run under a held transaction, and there
// the transport does not send the lost command again: it reports the reset, which the card layer throws.
void resetAtQuery(SdoReaderRig& rig, std::size_t at)
{
    rig.answerInstead = [&rig, at, done = false](const APDUCommand& cmd) mutable -> std::optional<APDUResponse> {
        if (done || cmd.ins != 0xCB || getDataCount(rig.log()) != at)
            return std::nullopt;
        done = true;
        rig.card.selectedFid = kMf;
        throw std::runtime_error("the card was reset");
    };
}

// The questions of a listing of the measured card: one in the root, three in the signature DF, two of which stay
// open after their own numbers, so that DF is asked through to its end -- and 22, which no object defines, is
// "none" only because of that.
const std::vector<Question> kListingQuestions = {
    {kInMf, 0x13}, {kInSignatureDf, 0x2C}, {kInSignatureDf, 0x29}, {kInSignatureDf, 0x22}};

bool recordsAbsent(const pkcs15::SdoSearchMemory& memory)
{
    return std::ranges::any_of(memory.authStates, [](const auto& entry) { return entry.second.kind == Kind::Absent; });
}

// Every object query of @p log from @p mark on was sent in the DF the question it belongs to names: the root for
// the numbers asked there, the signature DF for the rest.
void expectNoQueryLeftItsDf(const SdoReaderRig& rig, std::size_t mark)
{
    for (const auto& query : objectQueries(rig.log(), mark))
        EXPECT_TRUE(query.df == kMf || query.df == kSignatureDf) << query;
}

} // namespace

// The reset comes while the signature DF is asked through. Were the pass to go on, the rest of its numbers would
// be answered from the root, where none of them is an authentication state, and it would end with "no object
// defines 22" -- said of a DF it was no longer in. It does not go on: the search fails, records nothing, and the
// DF is not taken for current any more.
TEST(Pkcs15CardReset, ResetInsideAPassRecordsNothing)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    pkcs15::PKCS15Card::CurrentDf current;
    resetAtQuery(rig, 10); // four own numbers, then the sixth number of the pass

    EXPECT_THROW(static_cast<void>(card.authStatesFor(kListingQuestions, heldOnTheMeasuredCard, memory,
                                                      pkcs15::PKCS15Card::steadyNow, &current)),
                 std::runtime_error);

    EXPECT_EQ(getDataCount(rig.log()), 10u) << "nothing was asked after the reset";
    EXPECT_TRUE(memory.authStates.empty());
    EXPECT_FALSE(recordsAbsent(memory));
    EXPECT_FALSE(current.has_value());

    // The search that comes after it starts from the application, and what it then says of 22 it says of the
    // signature DF, asked through from its first number.
    const std::size_t mark = rig.log().size();
    const auto answers =
        card.authStatesFor(kListingQuestions, heldOnTheMeasuredCard, memory, pkcs15::PKCS15Card::steadyNow, &current);
    const auto selects = selectsFrom(rig.log(), mark);
    ASSERT_GE(selects.size(), 2u);
    EXPECT_EQ(selects[0], kApplication);
    EXPECT_EQ(selects[1], kMf);
    ASSERT_EQ(answers.size(), 4u);
    EXPECT_EQ(answers[1].kind, Kind::Found);
    EXPECT_EQ(answers[2].kind, Kind::Found);
    EXPECT_EQ(answers[3].kind, Kind::Absent);
    const auto queries = objectQueries(rig.log(), mark);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x01}), 1u);
    EXPECT_EQ(countOf(queries, {kSignatureDf, false, 0x1F}), 1u);
}

// The same without a current DF kept by the caller: inside a pass nothing is selected between two numbers either.
TEST(Pkcs15CardReset, ResetInsideAPassRecordsNothingWithoutACurrentDf)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    resetAtQuery(rig, 10);

    EXPECT_THROW(static_cast<void>(card.authStatesFor(kListingQuestions, heldOnTheMeasuredCard, memory)),
                 std::runtime_error);

    EXPECT_EQ(getDataCount(rig.log()), 10u);
    EXPECT_TRUE(memory.authStates.empty());
}

// The reset comes at the last own number of the signature DF, the step before that DF is asked through -- with no
// SELECT in between, since it is current. The pass does not begin.
TEST(Pkcs15CardReset, ResetAtTheOwnNumbersRecordsNothingAndBeginsNoPass)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::SdoSearchMemory memory;
    pkcs15::PKCS15Card::CurrentDf current;
    resetAtQuery(rig, 4); // 13 in the root; 2C, 29 and now 22 in the signature DF

    EXPECT_THROW(static_cast<void>(card.authStatesFor(kListingQuestions, heldOnTheMeasuredCard, memory,
                                                      pkcs15::PKCS15Card::steadyNow, &current)),
                 std::runtime_error);

    EXPECT_EQ(getDataCount(rig.log()), 4u) << "no number of the pass was asked";
    EXPECT_TRUE(memory.authStates.empty());
    EXPECT_FALSE(current.has_value());
    expectNoQueryLeftItsDf(rig, 0);
}

// After a reset between two objects of one DF the second is not asked for from where the reset left the card: the
// application and the path are selected again, and the object is read.
TEST(Pkcs15CardReset, NextReadSelectsAgain)
{
    SdoReaderRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    pkcs15::PKCS15Card::CurrentDf current;
    resetAtQuery(rig, 2); // the usage part of the signature PIN

    EXPECT_THROW(static_cast<void>(card.readPinObject(pinNamed(kSignaturePinRef), kInSignatureDf, &current)),
                 std::runtime_error);
    ASSERT_FALSE(current.has_value());
    const std::size_t mark = rig.log().size();

    const auto key = card.readKeyObject(kSignatureKeyRef, kInSignatureDf, &current);

    EXPECT_EQ(selectsFrom(rig.log(), mark), (std::vector<std::uint16_t>{kApplication, kMf, kSignatureDf}));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->df, kInSignatureDf);
}
