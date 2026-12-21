// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief How the opensc-plugin finds the PIN object a changePIN names.
///
/// Drives the plugin's change-dispatch seam with synthetic sc_pkcs15
/// auth objects and injected driver entry points — pure struct input, no
/// card I/O (the OpenscPinLifecycleTests harness pattern: the test target
/// compiles the plugin translation unit directly, so the seam needs no
/// symbol export from the plugin shared object).
///
/// Contract under test: the change goes to the one PIN object whose
/// published id (PinStatusEntry::id) the caller names. An id that names no
/// object, or more than one, is refused as PluginError with ZERO driver
/// dispatch.

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>

#include <libopensc/opensc.h>
#include <libopensc/pkcs15.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <vector>

#include "opensc_session.h"
#include "pin_lifecycle_derivation.h"

// Internal seam defined in lib/opensc-plugin/src/opensc_card_plugin.cpp
// (compiled into this test binary). Alias underlying types must match the
// definition exactly — drift fails loudly at link time.
namespace LibreSCRS::OpenSc {
using ChangePinFn = int (*)(sc_pkcs15_card_t*, sc_pkcs15_object_t*, const unsigned char*, std::size_t,
                            const unsigned char*, std::size_t);
using RefreshPinInfoFn = int (*)(sc_pkcs15_card_t*, sc_pkcs15_object_t*);
LibreSCRS::Plugin::PINResult changePinWithSelector(sc_pkcs15_card_t* p15card, sc_pkcs15_object_t* const* pinObjs,
                                                   int pinCount, const LibreSCRS::Plugin::PinId& pin,
                                                   const LibreSCRS::Secure::String& oldPin,
                                                   const LibreSCRS::Secure::String& newPin, ChangePinFn changeFn,
                                                   RefreshPinInfoFn refreshFn);
std::vector<LibreSCRS::Plugin::PinStatusEntry> buildPinStatusEntries(const sc_pkcs15_card_t& card,
                                                                     sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                                                     const char* driverShortName,
                                                                     std::span<const LibreSCRS::Plugin::KeyData> keys);
// The same seams for a row whose PIN state is read from the card -- the
// change with a state read, the state read of every PIN, and the records --
// are declared in opensc_session.h. The two alias types above are declared
// there as well, so a drift in either one now fails at compile time, as a
// conflicting redeclaration, and no longer waits for the link.
} // namespace LibreSCRS::OpenSc

using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;

namespace {

/// Everything the fake driver observed. Records the addressed object, the
/// credential LENGTHS and whether each credential pointer was null (never
/// the bytes).
struct DriverLog
{
    std::vector<sc_pkcs15_object_t*> changeTargets;
    std::vector<std::size_t> oldLens;
    std::vector<std::size_t> newLens;
    std::vector<bool> oldWasNull;
    std::vector<bool> newWasNull;
    int refreshCalls = 0;
};

DriverLog driverLog;

int fakeChangePin(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* pinObj, const unsigned char* oldPin,
                  std::size_t oldLen, const unsigned char* newPin, std::size_t newLen)
{
    driverLog.changeTargets.push_back(pinObj);
    driverLog.oldLens.push_back(oldLen);
    driverLog.newLens.push_back(newLen);
    driverLog.oldWasNull.push_back(oldPin == nullptr);
    driverLog.newWasNull.push_back(newPin == nullptr);
    return 0; // SC_SUCCESS
}

int fakeRefreshPinInfo(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* /*pinObj*/)
{
    ++driverLog.refreshCalls;
    return 0;
}

/// Builds a zeroed AUTH_PIN object wired to @p info (which must outlive
/// the returned object).
sc_pkcs15_object makeAuthObject(const char* label, sc_pkcs15_auth_info& info)
{
    sc_pkcs15_object obj{};
    obj.type = SC_PKCS15_TYPE_AUTH_PIN;
    std::strncpy(obj.label, label, sizeof(obj.label) - 1);
    obj.data = &info;
    return obj;
}

sc_path_t pathOf(std::initializer_list<std::uint8_t> bytes)
{
    sc_path_t path{};
    std::copy(bytes.begin(), bytes.end(), path.value);
    path.len = bytes.size();
    path.type = SC_PATH_TYPE_PATH;
    return path;
}

/// A PIN of the whole card.
sc_pkcs15_auth_info makeAuthInfo(int reference, int triesLeft)
{
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    info.attrs.pin.reference = reference;
    info.tries_left = triesLeft;
    return info;
}

/// A local PIN whose record carries @p path.
sc_pkcs15_auth_info makeLocalAuthInfo(int reference, std::initializer_list<std::uint8_t> path)
{
    sc_pkcs15_auth_info info = makeAuthInfo(reference, 3);
    info.attrs.pin.flags |= SC_PKCS15_PIN_FLAG_LOCAL;
    info.path = pathOf(path);
    return info;
}

/// Two-PIN fake card: "pin-1-label" (ref 0x01) and "pin-2-label" (ref
/// 0x03), both PINs of the whole card. OpenSC gave it no application file.
struct TwoPinCard
{
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info firstInfo = makeAuthInfo(0x01, 3);
    sc_pkcs15_auth_info secondInfo = makeAuthInfo(0x03, 3);
    sc_pkcs15_object first = makeAuthObject("pin-1-label", firstInfo);
    sc_pkcs15_object second = makeAuthObject("pin-2-label", secondInfo);
    sc_pkcs15_object* objs[2] = {&first, &second};
};

PINResult callChangePinOn(sc_pkcs15_card_t& p15card, sc_pkcs15_object_t* const* objs, int count, const PinId& pin)
{
    const LibreSCRS::Secure::String oldPin{"1234"};
    const LibreSCRS::Secure::String newPin{"56789"};
    return LibreSCRS::OpenSc::changePinWithSelector(&p15card, objs, count, pin, oldPin, newPin, &fakeChangePin,
                                                    &fakeRefreshPinInfo);
}

/// The ids the plugin publishes for @p objs, in the PIN list's order.
std::vector<PinId> publishedPinIds(const sc_pkcs15_card_t& p15card, sc_pkcs15_object_t* const* objs, int count)
{
    std::vector<PinId> ids;
    for (const auto& entry : LibreSCRS::OpenSc::buildPinStatusEntries(p15card, objs, count, nullptr, {}))
        ids.push_back(entry.id);
    return ids;
}

void expectNoDriverCall()
{
    EXPECT_TRUE(driverLog.changeTargets.empty());
    EXPECT_EQ(driverLog.refreshCalls, 0);
}

} // namespace

// The id of the SECOND enumerated PIN object dispatches the change to THAT
// object — never to the first one.
TEST(OpenscChangePinSelector, PinIdTargetsTheNamedObject)
{
    TwoPinCard card;

    driverLog = {};
    const auto result = callChangePinOn(card.p15card, card.objs, 2, PinId{0x03, PinScope::Global, {}});
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(result.retriesLeft, std::optional<int>{3});
    EXPECT_FALSE(result.blocked);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.changeTargets[0], &card.second);
    EXPECT_EQ(driverLog.oldLens[0], 4u);
    EXPECT_EQ(driverLog.newLens[0], 5u);
    EXPECT_EQ(driverLog.refreshCalls, 1);
}

// An id that names no PIN object is a refusal, not a fallback: PluginError
// with retriesLeft unset, not blocked, and ZERO driver dispatch (nothing
// reached the card). A reference the card does have, under a scope it does
// not have it in, names no object either; nor does anything on a card
// without PIN objects.
TEST(OpenscChangePinSelector, UnknownPinIdIsRefusedWithoutApdu)
{
    TwoPinCard card;
    const std::vector<PinId> unknown = {PinId{0x09, PinScope::Global, {}}, PinId{0x01, PinScope::Application, {}},
                                        PinId{0x01, PinScope::Df, {0x0D, 0xF5}}};
    for (const auto& pin : unknown) {
        driverLog = {};
        const auto result = callChangePinOn(card.p15card, card.objs, 2, pin);
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_EQ(result.retriesLeft, std::nullopt);
        EXPECT_FALSE(result.blocked);
        expectNoDriverCall();
    }

    driverLog = {};
    EXPECT_EQ(callChangePinOn(card.p15card, nullptr, 0, PinId{0x01, PinScope::Global, {}}).outcome,
              PINResultOutcome::PluginError);
    expectNoDriverCall();
}

// One reference byte under two scopes is two PIN objects, and each is changed
// under its own id only.
TEST(OpenscChangePinSelector, SameReferenceTwoScopesChangesOnlyTheNamedOne)
{
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info cardInfo = makeAuthInfo(0x06, 3);
    sc_pkcs15_auth_info dfInfo = makeLocalAuthInfo(0x06, {0x3F, 0x00, 0x0D, 0xF5});
    sc_pkcs15_object cardPin = makeAuthObject("card-pin", cardInfo);
    sc_pkcs15_object dfPin = makeAuthObject("df-pin", dfInfo);
    sc_pkcs15_object* objs[] = {&cardPin, &dfPin};

    const PinId cardId{0x06, PinScope::Global, {}};
    const PinId dfId{0x06, PinScope::Df, {0x0D, 0xF5}};
    ASSERT_EQ(publishedPinIds(p15card, objs, 2), (std::vector<PinId>{cardId, dfId}));

    driverLog = {};
    EXPECT_EQ(callChangePinOn(p15card, objs, 2, dfId).outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.changeTargets[0], &dfPin);

    driverLog = {};
    EXPECT_EQ(callChangePinOn(p15card, objs, 2, cardId).outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.changeTargets[0], &cardPin);
}

// Two PIN objects under one id: the id names both, so it names neither, and
// no PIN is changed.
TEST(OpenscChangePinSelector, DuplicatePinIdIsRefused)
{
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info firstInfo = makeAuthInfo(0x06, 3);
    sc_pkcs15_auth_info secondInfo = makeAuthInfo(0x06, 3);
    sc_pkcs15_object first = makeAuthObject("first", firstInfo);
    sc_pkcs15_object second = makeAuthObject("second", secondInfo);
    sc_pkcs15_object* objs[] = {&first, &second};
    const PinId both{0x06, PinScope::Global, {}};
    ASSERT_EQ(publishedPinIds(p15card, objs, 2), (std::vector<PinId>{both, both}));

    driverLog = {};
    const auto result = callChangePinOn(p15card, objs, 2, both);
    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    expectNoDriverCall();
}

// A PIN object whose path is the application's own is published as a PIN of
// the application, and the change finds it under exactly that published id.
// The same PIN spelled as a PIN of a DF with the application's path is
// another name: it finds nothing.
namespace {

struct PinVerb
{
    const char* name;
    PINResult (*call)(sc_pkcs15_card_t&, sc_pkcs15_object_t* const*, int, const PinId&);
};

std::ostream& operator<<(std::ostream& os, const PinVerb& verb)
{
    return os << verb.name;
}

class OpenscChangePinSelectorVerb : public ::testing::TestWithParam<PinVerb>
{};

} // namespace

TEST_P(OpenscChangePinSelectorVerb, PublishedPinIdResolves)
{
    constexpr int kReference = 0x85;
    sc_file_t application{};
    application.path = pathOf({0x3F, 0x00, 0x50, 0x15});
    sc_pkcs15_card_t p15card{};
    p15card.file_app = &application;
    sc_pkcs15_auth_info otherInfo = makeAuthInfo(0x01, 3);
    sc_pkcs15_auth_info info = makeLocalAuthInfo(kReference, {0x3F, 0x00, 0x50, 0x15});
    sc_pkcs15_object other = makeAuthObject("card-pin", otherInfo);
    sc_pkcs15_object pin = makeAuthObject("application-pin", info);
    sc_pkcs15_object* objs[] = {&other, &pin};

    const auto ids = publishedPinIds(p15card, objs, 2);
    ASSERT_EQ(ids.size(), 2u);
    ASSERT_EQ(ids[1], (PinId{kReference, PinScope::Application, {}}));

    driverLog = {};
    const auto found = GetParam().call(p15card, objs, 2, ids[1]);
    EXPECT_EQ(found.outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    ASSERT_EQ(driverLog.changeTargets[0], &pin);
    EXPECT_EQ(static_cast<const sc_pkcs15_auth_info_t*>(driverLog.changeTargets[0]->data)->attrs.pin.reference,
              kReference);

    driverLog = {};
    const auto unpublished = GetParam().call(p15card, objs, 2, PinId{kReference, PinScope::Df, {0x50, 0x15}});
    EXPECT_EQ(unpublished.outcome, PINResultOutcome::PluginError);
    expectNoDriverCall();
}

INSTANTIATE_TEST_SUITE_P(, OpenscChangePinSelectorVerb, ::testing::Values(PinVerb{"changePIN", &callChangePinOn}),
                         [](const ::testing::TestParamInfo<PinVerb>& info) { return std::string{info.param.name}; });

// ---------------------------------------------------------------------------
// An empty value. Where neither the card nor the reader takes the PIN itself,
// an empty value is refused before the driver is asked for anything. Where
// one of them does, an empty value is how the host asks for that, and the
// call goes to the driver as it always has: a null pointer of length zero.
// ---------------------------------------------------------------------------

namespace {

const LibreSCRS::Secure::String kNoValue{};
const LibreSCRS::Secure::String kOldValue{"1234"};
const LibreSCRS::Secure::String kNewValue{"56789"};
const PinId kFirstPin{0x01, PinScope::Global, {}};

PINResult changeWith(sc_pkcs15_card_t* p15card, sc_pkcs15_object_t* const* objs, int count,
                     const LibreSCRS::Secure::String& oldPin, const LibreSCRS::Secure::String& newPin)
{
    return LibreSCRS::OpenSc::changePinWithSelector(p15card, objs, count, kFirstPin, oldPin, newPin, &fakeChangePin,
                                                    &fakeRefreshPinInfo);
}

void expectRefusedAsInvalidPin(const PINResult& result)
{
    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_FALSE(result.blocked);
    expectNoDriverCall();
}

/// The two-PIN card on a card object and a reader, neither of which takes a
/// PIN itself until a test says so.
struct TwoPinCardInAReader : TwoPinCard
{
    sc_reader_t reader{};
    sc_card_t card{};

    TwoPinCardInAReader()
    {
        card.reader = &reader;
        p15card.card = &card;
    }
};

} // namespace

TEST(OpenscEmptySecret, EmptyOldPinWithoutOnCardEntryIsRefused)
{
    TwoPinCardInAReader card;
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kNoValue, kNewValue));
}

TEST(OpenscEmptySecret, EmptyNewPinWithoutOnCardEntryIsRefused)
{
    TwoPinCardInAReader card;
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kOldValue, kNoValue));
}

// A card nobody can ask has no way of taking a PIN itself: no card object
// behind the PKCS#15 one, and no PKCS#15 one at all.
TEST(OpenscEmptySecret, EmptyPinWithoutACardObjectIsRefused)
{
    TwoPinCard card;
    ASSERT_EQ(card.p15card.card, nullptr);
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kNoValue, kNewValue));
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kOldValue, kNoValue));

    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(nullptr, card.objs, 2, kNoValue, kNewValue));
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(nullptr, card.objs, 2, kOldValue, kNoValue));
}

TEST(OpenscEmptySecret, EmptyPinWithACardButNoReaderIsRefused)
{
    TwoPinCardInAReader card;
    card.card.reader = nullptr;
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kNoValue, kNewValue));
    driverLog = {};
    expectRefusedAsInvalidPin(changeWith(&card.p15card, card.objs, 2, kOldValue, kNoValue));
}

namespace {

// Either side empty reaches the driver once, addressed to the named object:
// the empty side a null pointer of length zero, the other its own bytes.
void expectEmptyValuesReachTheDriver(TwoPinCardInAReader& card)
{
    driverLog = {};
    EXPECT_EQ(changeWith(&card.p15card, card.objs, 2, kNoValue, kNewValue).outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.changeTargets[0], &card.first);
    EXPECT_EQ(driverLog.oldLens[0], 0u);
    EXPECT_TRUE(driverLog.oldWasNull[0]);
    EXPECT_EQ(driverLog.newLens[0], 5u);
    EXPECT_FALSE(driverLog.newWasNull[0]);
    EXPECT_EQ(driverLog.refreshCalls, 1);

    driverLog = {};
    EXPECT_EQ(changeWith(&card.p15card, card.objs, 2, kOldValue, kNoValue).outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.changeTargets[0], &card.first);
    EXPECT_EQ(driverLog.oldLens[0], 4u);
    EXPECT_FALSE(driverLog.oldWasNull[0]);
    EXPECT_EQ(driverLog.newLens[0], 0u);
    EXPECT_TRUE(driverLog.newWasNull[0]);
    EXPECT_EQ(driverLog.refreshCalls, 1);
}

} // namespace

TEST(OpenscEmptySecret, EmptyPinWithProtectedAuthenticationPathGoesThrough)
{
    TwoPinCardInAReader card;
    card.card.caps |= SC_CARD_CAP_PROTECTED_AUTHENTICATION_PATH;
    expectEmptyValuesReachTheDriver(card);
}

TEST(OpenscEmptySecret, EmptyPinWithPinPadReaderGoesThrough)
{
    TwoPinCardInAReader card;
    card.reader.capabilities |= SC_READER_CAP_PIN_PAD;
    expectEmptyValuesReachTheDriver(card);
}

// A value that is not empty is never held back, whatever the card and the
// reader can do: both pointers reach the driver with their bytes.
TEST(OpenscEmptySecret, ValuesThatAreNotEmptyReachTheDriverWithTheirBytes)
{
    TwoPinCardInAReader card;
    driverLog = {};
    EXPECT_EQ(changeWith(&card.p15card, card.objs, 2, kOldValue, kNewValue).outcome, PINResultOutcome::Ok);
    ASSERT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_EQ(driverLog.oldLens[0], 4u);
    EXPECT_EQ(driverLog.newLens[0], 5u);
    EXPECT_FALSE(driverLog.oldWasNull[0]);
    EXPECT_FALSE(driverLog.newWasNull[0]);
}

// ── the counter after a change, on a row that reads PIN state from the card ─
//
// On such a row the library's own refresh is never called: through the
// card's driver it would send the state query, also where this run may not
// ask the card. The counter is read by the plugin's own state read when the
// run allows it, and published only when that read succeeded; otherwise the
// result carries what the change itself left in the directory object.

namespace {

using LibreSCRS::Plugin::Internal::PinCardFacts;

/// What the injected state read answers, and how often it was asked.
struct StateReadLog
{
    int rc = SC_SUCCESS;
    PinCardFacts facts;
    std::vector<PinId> asked;
};

StateReadLog stateReadLog;

int fakeReadPinState(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* /*pin*/, const PinId& id, PinCardFacts* facts,
                     ::pkcs15::SdoObject* /*object*/, LibreSCRS::OpenSc::CurrentDf* /*current*/)
{
    stateReadLog.asked.push_back(id);
    if (stateReadLog.rc == SC_SUCCESS)
        *facts = stateReadLog.facts;
    return stateReadLog.rc;
}

void scriptStateRead(int rc, std::optional<int> left = {}, std::optional<int> max = {})
{
    stateReadLog = {};
    stateReadLog.rc = rc;
    stateReadLog.facts.retriesLeft = left;
    stateReadLog.facts.retriesMax = max;
    stateReadLog.facts.blocked = left == 0;
}

/// What a refused change leaves in the directory object, as a driver does.
int triesLeftAfterChange = -1;

int fakeRefusedChangePin(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* pinObj, const unsigned char* /*oldPin*/,
                         std::size_t /*oldLen*/, const unsigned char* /*newPin*/, std::size_t /*newLen*/)
{
    driverLog.changeTargets.push_back(pinObj);
    static_cast<sc_pkcs15_auth_info_t*>(pinObj->data)->tries_left = triesLeftAfterChange;
    return SC_ERROR_PIN_CODE_INCORRECT;
}

PINResult changeReadingState(TwoPinCard& card, bool allowed, LibreSCRS::OpenSc::ChangePinFn changeFn = &fakeChangePin,
                             LibreSCRS::OpenSc::ReadPinStateFn readFn = &fakeReadPinState)
{
    const LibreSCRS::Secure::String oldPin{"1234"};
    const LibreSCRS::Secure::String newPin{"56789"};
    return LibreSCRS::OpenSc::changePinWithSelector(&card.p15card, card.objs, 2, kFirstPin, oldPin, newPin, changeFn,
                                                    &fakeRefreshPinInfo, readFn, allowed);
}

} // namespace

TEST(OpenscCardStateAfterChange, OnARowThatReadsStateTheRefreshIsNeverCalled)
{
    for (const bool allowed : {true, false}) {
        SCOPED_TRACE(allowed);
        TwoPinCard card;
        driverLog = {};
        scriptStateRead(SC_SUCCESS, 3, 3);
        EXPECT_EQ(changeReadingState(card, allowed).outcome, PINResultOutcome::Ok);
        ASSERT_EQ(driverLog.changeTargets.size(), 1u);
        EXPECT_EQ(driverLog.changeTargets[0], &card.first);
        EXPECT_EQ(driverLog.refreshCalls, 0);
    }
}

// The state read is asked once, about the PIN the change named, and its
// answer is the counter: not the one the directory object holds.
TEST(OpenscCardStateAfterChange, AStateReadThatSucceedsIsTheCounter)
{
    TwoPinCard card; // the directory objects hold 3
    driverLog = {};
    scriptStateRead(SC_SUCCESS, 2, 3);
    const PINResult result = changeReadingState(card, true);
    EXPECT_EQ(stateReadLog.asked, (std::vector<PinId>{kFirstPin}));
    EXPECT_EQ(result.retriesLeft, 2);
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(card.firstInfo.tries_left, 3) << "the read leaves the directory object alone";

    // A refused change after which the card says no tries are left.
    driverLog = {};
    scriptStateRead(SC_SUCCESS, 0, 3);
    triesLeftAfterChange = 1;
    const PINResult blocked = changeReadingState(card, true, &fakeRefusedChangePin);
    EXPECT_EQ(blocked.retriesLeft, 0);
    EXPECT_TRUE(blocked.blocked);
    EXPECT_EQ(blocked.outcome, PINResultOutcome::Blocked);

    // A card that keeps no counter: the read succeeded and gave none.
    driverLog = {};
    scriptStateRead(SC_SUCCESS);
    triesLeftAfterChange = 1;
    const PINResult uncounted = changeReadingState(card, true, &fakeRefusedChangePin);
    EXPECT_FALSE(uncounted.retriesLeft.has_value());
    EXPECT_FALSE(uncounted.blocked);
}

// A state read that fails publishes what the change itself left -- exactly
// what the same call gives with no state read and a refresh that does
// nothing -- and never the answer of a read that succeeded earlier, in a
// listing or after another change.
TEST(OpenscCardStateAfterChange, AStateReadThatFailsPublishesNothingOfAnEarlierOne)
{
    TwoPinCard card;
    driverLog = {};

    // An earlier listing that read the card: two tries left, and blocked for
    // the second look.
    scriptStateRead(SC_SUCCESS, 2, 3);
    const auto states =
        LibreSCRS::OpenSc::readPinStates(card.p15card, card.objs, 2, "srbeid2", true, &fakeReadPinState);
    const auto listed = LibreSCRS::OpenSc::buildPinStatusEntries(card.p15card, card.objs, 2, "srbeid2", {}, states);
    ASSERT_EQ(listed.size(), 2u);
    EXPECT_EQ(stateReadLog.asked.size(), 2u);
    EXPECT_EQ(listed[0].retriesLeft, 2);
    EXPECT_EQ(card.firstInfo.tries_left, 3) << "the listing left the directory object alone";

    // An earlier change whose read succeeded, with the same counter.
    scriptStateRead(SC_SUCCESS, 2, 3);
    EXPECT_EQ(changeReadingState(card, true).retriesLeft, 2);

    // The change is refused and leaves one try; the read after it fails.
    triesLeftAfterChange = 1;
    scriptStateRead(SC_ERROR_CARD_CMD_FAILED, 2, 3);
    const PINResult result = changeReadingState(card, true, &fakeRefusedChangePin);
    EXPECT_EQ(stateReadLog.asked.size(), 1u);
    EXPECT_EQ(driverLog.refreshCalls, 0);

    // The same call through the form without a state read.
    const LibreSCRS::Secure::String oldPin{"1234"};
    const LibreSCRS::Secure::String newPin{"56789"};
    const PINResult asToday = LibreSCRS::OpenSc::changePinWithSelector(
        &card.p15card, card.objs, 2, kFirstPin, oldPin, newPin, &fakeRefusedChangePin, &fakeRefreshPinInfo);

    EXPECT_EQ(result.retriesLeft, 1);
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, asToday.retriesLeft);
    EXPECT_EQ(result.blocked, asToday.blocked);
    EXPECT_EQ(result.outcome, asToday.outcome);
}

// Where this run may not ask the card, nobody asks it after the change:
// neither the state read nor the library's refresh.
TEST(OpenscCardStateAfterChange, WhenReadingIsNotAllowedTheCardIsNotAsked)
{
    TwoPinCard card;
    driverLog = {};
    scriptStateRead(SC_SUCCESS, 2, 3);
    triesLeftAfterChange = 1;
    const PINResult result = changeReadingState(card, false, &fakeRefusedChangePin);
    EXPECT_TRUE(stateReadLog.asked.empty());
    EXPECT_EQ(driverLog.refreshCalls, 0);
    EXPECT_EQ(result.retriesLeft, 1) << "what the change left, not the read's 2";
    EXPECT_FALSE(result.blocked);
}

// A local PIN without a path on a card that gave no application DF has no
// place to be asked in: the state read is not called for it.
TEST(OpenscCardStateAfterChange, WithoutAnApplicationDfThePinIsNotAsked)
{
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info info = makeAuthInfo(0x01, 3);
    info.attrs.pin.flags |= SC_PKCS15_PIN_FLAG_LOCAL;
    sc_pkcs15_object object = makeAuthObject("local", info);
    sc_pkcs15_object* objs[] = {&object};

    driverLog = {};
    scriptStateRead(SC_SUCCESS, 2, 3);
    const LibreSCRS::Secure::String oldPin{"1234"};
    const LibreSCRS::Secure::String newPin{"56789"};
    const PINResult result =
        LibreSCRS::OpenSc::changePinWithSelector(&p15card, objs, 1, PinId{0x01, PinScope::Application, {}}, oldPin,
                                                 newPin, &fakeChangePin, &fakeRefreshPinInfo, &fakeReadPinState, true);
    EXPECT_EQ(driverLog.changeTargets.size(), 1u);
    EXPECT_TRUE(stateReadLog.asked.empty());
    EXPECT_EQ(driverLog.refreshCalls, 0);
    EXPECT_EQ(result.retriesLeft, 3);
}

// Without a state read the form is the one every other row takes: the
// refresh is called exactly once and the result is that of the form the
// callers had before, whatever the run allows.
TEST(OpenscCardStateAfterChange, WithoutAStateReaderTheRefreshIsCalledAsToday)
{
    for (const bool allowed : {true, false}) {
        SCOPED_TRACE(allowed);
        TwoPinCard card;
        triesLeftAfterChange = 1;

        driverLog = {};
        scriptStateRead(SC_SUCCESS, 2, 3);
        const PINResult result = changeReadingState(card, allowed, &fakeRefusedChangePin, nullptr);
        EXPECT_EQ(driverLog.refreshCalls, 1);
        EXPECT_TRUE(stateReadLog.asked.empty());

        driverLog = {};
        const LibreSCRS::Secure::String oldPin{"1234"};
        const LibreSCRS::Secure::String newPin{"56789"};
        const PINResult asToday = LibreSCRS::OpenSc::changePinWithSelector(
            &card.p15card, card.objs, 2, kFirstPin, oldPin, newPin, &fakeRefusedChangePin, &fakeRefreshPinInfo);
        EXPECT_EQ(driverLog.refreshCalls, 1);

        // Recorded from the form the callers had before: one try left, a wrong PIN.
        EXPECT_EQ(result.retriesLeft, 1);
        EXPECT_FALSE(result.blocked);
        EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
        EXPECT_EQ(result.retriesLeft, asToday.retriesLeft);
        EXPECT_EQ(result.blocked, asToday.blocked);
        EXPECT_EQ(result.outcome, asToday.outcome);
    }
}
