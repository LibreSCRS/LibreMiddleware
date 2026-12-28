// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief Lifecycle classification tests for the opensc-plugin PIN path.
///
/// Drives the plugin's evidence-building seam with synthetic sc_pkcs15
/// auth objects — pure struct construction, no card I/O, mirroring the
/// getPINList non-consumption invariant. The test target compiles the
/// plugin translation unit directly (same pattern OpenScBridgeTests uses
/// for the reader bridge), so the seam needs no symbol export from the
/// plugin shared object.

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <libopensc/opensc.h>
#include <libopensc/pkcs15.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <format>
#include <initializer_list>
#include <map>
#include <optional>
#include <span>
#include <vector>

#include "opensc_session.h"
#include "pin_family_quirks.h"
#include "pin_lifecycle_derivation.h"

// Internal seam defined in lib/opensc-plugin/src/opensc_card_plugin.cpp
// (compiled into this test binary).
namespace LibreSCRS::OpenSc {
std::vector<LibreSCRS::Plugin::PinStatusEntry> buildPinStatusEntries(const sc_pkcs15_card_t& card,
                                                                     sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                                                     const char* driverShortName,
                                                                     std::span<const LibreSCRS::Plugin::KeyData> keys);
// The same seam with what the card said about each PIN, and the function
// that asks the card, are declared in opensc_session.h.
} // namespace LibreSCRS::OpenSc

using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::UnblockStyle;

namespace {

/// A card OpenSC gave no application file: every PIN here is named by its
/// reference and its flags alone.
const sc_pkcs15_card_t kCard{};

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

} // namespace

TEST(OpenscPinLifecycle, NeedsChangePropagates)
{
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    info.attrs.pin.reference = 0x01;
    info.tries_left = 3;
    // Drivers OR the needs-change bit onto the logged state (see the
    // vendored esteid2025 driver), so the signal is a bit test.
    info.logged_in = SC_PIN_STATE_LOGGED_OUT | SC_PIN_STATE_NEEDS_CHANGE;

    sc_pkcs15_object obj = makeAuthObject("PIN1", info);
    sc_pkcs15_object* objs[] = {&obj};

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, nullptr, {});
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].state, PinState::NeedsChange);
    // No quirk row for this driver family, but the card demands a change
    // before use — the change action must be offered (a needs-change
    // state with no offered change verb would be a dead end).
    EXPECT_TRUE(entries[0].canChange);
}

TEST(OpenscPinLifecycle, QuirklessFamilyKeepsEvidenceOnlyChangeAdvertisement)
{
    // Families without a quirk row keep the evidence-only change
    // advertisement this plugin shipped before the derivation engine:
    // any non-PUK, non-SO object without the change-disabled flag.
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    info.attrs.pin.reference = 0x01;
    info.tries_left = 3;

    sc_pkcs15_object obj = makeAuthObject("PIN1", info);
    sc_pkcs15_object* objs[] = {&obj};

    {
        const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, nullptr, {});
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_TRUE(entries[0].canChange);
    }

    info.attrs.pin.flags |= SC_PKCS15_PIN_FLAG_CHANGE_DISABLED; // card veto
    const auto vetoed = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, nullptr, {});
    ASSERT_EQ(vetoed.size(), 1u);
    EXPECT_FALSE(vetoed[0].canChange);
}

TEST(OpenscPinLifecycle, EmptyLabelIsListedAsTheCardCarriesIt)
{
    // A label is the card's, byte for byte: an object without one is listed
    // with an empty label, never with a name made up from its reference. Its
    // id tells it apart, and that is what a PIN operation names.
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    info.attrs.pin.reference = 0x02;
    info.tries_left = 3;

    sc_pkcs15_object obj = makeAuthObject("", info);
    sc_pkcs15_object* objs[] = {&obj};

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, nullptr, {});
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].label, "");
    EXPECT_EQ(entries[0].id.reference, 0x02);
}

TEST(OpenscPinLifecycle, TwoUnblockersResolvePerPinPuk)
{
    // Two PIN/PUK pairs (each PIN chained to its OWN unblocker via the
    // AODF authId): the unblock advertisement must evaluate the PUK the
    // chain names, never merely the first unblocker in enumeration
    // order. PUK B is exhausted, so only PIN A may advertise unblock.
    sc_pkcs15_auth_info pinAInfo{};
    pinAInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    pinAInfo.attrs.pin.reference = 0x80;
    pinAInfo.tries_left = 3;

    sc_pkcs15_auth_info pukAInfo{};
    pukAInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
    pukAInfo.attrs.pin.reference = 0x81;
    pukAInfo.tries_left = 3; // presentable
    pukAInfo.auth_id.value[0] = 0x02;
    pukAInfo.auth_id.len = 1;

    sc_pkcs15_auth_info pinBInfo{};
    pinBInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    pinBInfo.attrs.pin.reference = 0x82;
    pinBInfo.tries_left = 3;

    sc_pkcs15_auth_info pukBInfo{};
    pukBInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
    pukBInfo.attrs.pin.reference = 0x83;
    pukBInfo.tries_left = 0; // exhausted → NOT presentable
    pukBInfo.auth_id.value[0] = 0x04;
    pukBInfo.auth_id.len = 1;

    sc_pkcs15_object pinA = makeAuthObject("PIN A", pinAInfo);
    pinA.auth_id.value[0] = 0x02; // protected by PUK A
    pinA.auth_id.len = 1;
    sc_pkcs15_object pukA = makeAuthObject("PUK A", pukAInfo);
    sc_pkcs15_object pinB = makeAuthObject("PIN B", pinBInfo);
    pinB.auth_id.value[0] = 0x04; // protected by PUK B
    pinB.auth_id.len = 1;
    sc_pkcs15_object pukB = makeAuthObject("PUK B", pukBInfo);
    sc_pkcs15_object* objs[] = {&pinA, &pukA, &pinB, &pukB};

    // PIV row: the RRC command form is verified, so the chain outcome is
    // decided purely by the addressed PUK's presentability.
    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 4, "PIV-II", {});
    ASSERT_EQ(entries.size(), 4u);

    EXPECT_TRUE(entries[0].unblockable);
    EXPECT_EQ(entries[0].recovery, PinRecovery::HolderViaPuk);

    EXPECT_FALSE(entries[2].unblockable);
    EXPECT_NE(entries[2].recovery, PinRecovery::HolderViaPuk);

    // Each entry is named by its own reference, and the PIN that can be
    // unblocked names the PUK its chain resolves to -- by that PUK's id.
    using LibreSCRS::Plugin::PinId;
    using LibreSCRS::Plugin::PinScope;
    EXPECT_EQ(entries[0].id, (PinId{0x80, PinScope::Global, {}}));
    EXPECT_EQ(entries[1].id, (PinId{0x81, PinScope::Global, {}}));
    EXPECT_EQ(entries[2].id, (PinId{0x82, PinScope::Global, {}}));
    EXPECT_EQ(entries[0].unblockedBy, entries[1].id);
    EXPECT_FALSE(entries[2].unblockedBy.has_value());
}

TEST(OpenscPinLifecycle, UnblockingPinFlagYieldsPukKind)
{
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
    info.attrs.pin.reference = 0x81;
    info.tries_left = 3;

    sc_pkcs15_object obj = makeAuthObject("PUK", info);
    sc_pkcs15_object* objs[] = {&obj};

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, nullptr, {});
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].kind, PinKind::Puk);
}

TEST(OpenscPinLifecycle, SrbeidFamilyCanChangeAndIssuerRecovery)
{
    // Current Serbian CardEdge applet (vendored srbeid driver, single-PIN
    // model): the holder can change the PIN; a blocked PIN is recovered
    // through the issuer process (with guidance), never via a PUK.
    sc_pkcs15_auth_info info{};
    info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    info.attrs.pin.reference = 0x01;
    info.tries_left = 3;
    info.logged_in = SC_PIN_STATE_LOGGED_OUT;

    sc_pkcs15_object obj = makeAuthObject("PIN", info);
    sc_pkcs15_object* objs[] = {&obj};

    {
        const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, "srbeid", {});
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_EQ(entries[0].kind, PinKind::UserPin);
        EXPECT_EQ(entries[0].state, PinState::Operational);
        EXPECT_TRUE(entries[0].canChange);
        EXPECT_TRUE(entries[0].probeSafe);
    }

    info.tries_left = 0; // exhausted → blocked, issuer recovery
    const auto blocked = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 1, "srbeid", {});
    ASSERT_EQ(blocked.size(), 1u);
    EXPECT_EQ(blocked[0].state, PinState::Blocked);
    EXPECT_FALSE(blocked[0].unblockable);
    EXPECT_EQ(blocked[0].recovery, PinRecovery::IssuerProcess);
    EXPECT_TRUE(blocked[0].blockedGuidance.has_value());
}

TEST(OpenscPinLifecycle, PivFamilyGetsSetsNewPinStyle)
{
    // PIV application PIN (reference 0x80) protected/unblocked by the PUK
    // (reference 0x81). The chain is expressed AODF-style: the PIN
    // object's auth_id names the PUK auth object's own id, which the
    // caller resolves into the derivation engine's chain contract.
    sc_pkcs15_auth_info pinInfo{};
    pinInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    pinInfo.attrs.pin.reference = 0x80;
    pinInfo.tries_left = 3;
    pinInfo.logged_in = SC_PIN_STATE_LOGGED_OUT;

    sc_pkcs15_auth_info pukInfo{};
    pukInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
    pukInfo.attrs.pin.reference = 0x81;
    pukInfo.tries_left = 3; // presentable (not blocked)
    pukInfo.auth_id.value[0] = 0x02;
    pukInfo.auth_id.len = 1;

    sc_pkcs15_object pin = makeAuthObject("PIV Card Application PIN", pinInfo);
    pin.auth_id.value[0] = 0x02; // protected by the PUK object
    pin.auth_id.len = 1;
    sc_pkcs15_object puk = makeAuthObject("PIN Unblocking Key", pukInfo);
    sc_pkcs15_object* objs[] = {&pin, &puk};

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 2, "PIV-II", {});
    ASSERT_EQ(entries.size(), 2u);

    // PIV family quirks applied on the UserPin entry: verified RRC form +
    // resolved presentable PUK + no veto → unblockable, SetsNewPin style.
    EXPECT_EQ(entries[0].kind, PinKind::UserPin);
    EXPECT_TRUE(entries[0].unblockable);
    EXPECT_EQ(entries[0].unblockStyle, UnblockStyle::SetsNewPin);
    EXPECT_EQ(entries[0].recovery, PinRecovery::HolderViaPuk);
    EXPECT_TRUE(entries[0].canChange);
    EXPECT_TRUE(entries[0].probeSafe);
    ASSERT_TRUE(entries[0].retriesLeft.has_value());
    EXPECT_EQ(*entries[0].retriesLeft, 3);

    EXPECT_EQ(entries[1].kind, PinKind::Puk);
}

// The second applet suite's row says how its cards are unblocked, for the
// plugin that reads their own objects. Through this plugin the card is not
// read, and the command would be the library's: a PIN whose directory record
// names the unblocking PIN gets no unblock offer here.
TEST(OpenscPinLifecycle, SecondSuiteRowOffersNoUnblockThroughTheLibrary)
{
    sc_pkcs15_auth_info pinInfo{};
    pinInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    pinInfo.attrs.pin.reference = 0x86;
    pinInfo.tries_left = 3;
    pinInfo.logged_in = SC_PIN_STATE_LOGGED_OUT;

    sc_pkcs15_auth_info pukInfo{};
    pukInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
    pukInfo.attrs.pin.reference = 0x93;
    pukInfo.tries_left = 5; // presentable
    pukInfo.auth_id.value[0] = 0x03;
    pukInfo.auth_id.len = 1;

    sc_pkcs15_object pin = makeAuthObject("User PIN", pinInfo);
    pin.auth_id.value[0] = 0x03; // protected by the unblocking PIN's object
    pin.auth_id.len = 1;
    sc_pkcs15_object puk = makeAuthObject("Global PUK", pukInfo);
    sc_pkcs15_object* objs[] = {&pin, &puk};

    for (const int triesLeft : {3, 0}) { // usable, then blocked
        pinInfo.tries_left = triesLeft;
        const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(kCard, objs, 2, "srbeid2", {});
        ASSERT_EQ(entries.size(), 2u);
        EXPECT_EQ(entries[0].kind, PinKind::UserPin);
        EXPECT_EQ(entries[1].kind, PinKind::Puk);
        for (const auto& entry : entries) {
            EXPECT_FALSE(entry.unblockable) << entry.label;
            EXPECT_FALSE(entry.unblockedBy.has_value()) << entry.label;
            EXPECT_EQ(entry.unblockStyle, UnblockStyle::Unknown) << entry.label;
        }
    }
}

// A local PIN is named with its scope: the application's own when its record
// carries no path, the DF's when it names another one.
TEST(OpenscPinLifecycle, EntriesCarryThePinIdentity)
{
    using LibreSCRS::Plugin::PinId;
    using LibreSCRS::Plugin::PinScope;
    sc_file_t application{};
    application.path.value[0] = 0x3F;
    application.path.value[1] = 0x00;
    application.path.value[2] = 0x50;
    application.path.value[3] = 0x15;
    application.path.len = 4;
    sc_pkcs15_card_t card{};
    card.file_app = &application;

    sc_pkcs15_auth_info userInfo{};
    userInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_LOCAL;
    userInfo.attrs.pin.reference = 0x92;
    userInfo.tries_left = 3;
    userInfo.path = application.path;

    sc_pkcs15_auth_info signInfo = userInfo;
    signInfo.attrs.pin.reference = 0x93;
    signInfo.path.value[2] = 0x0D;
    signInfo.path.value[3] = 0xF5;

    sc_pkcs15_object user = makeAuthObject("User PIN", userInfo);
    sc_pkcs15_object sign = makeAuthObject("Signature PIN", signInfo);
    sc_pkcs15_object* objs[] = {&user, &sign};

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(card, objs, 2, nullptr, {});
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].id, (PinId{0x92, PinScope::Application, {}}));
    EXPECT_EQ(entries[1].id, (PinId{0x93, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_TRUE(entries[0].protects.empty());
}

// ── PIN state read from the card ────────────────────────────────────────────
//
// On the row whose family table says the state of a PIN is in the card's own
// objects, the plugin asks the card for each PIN and derives the record from
// the answer. The read is injected here: these cases hold what is asked, of
// whom, and what becomes of each answer. That the driver's own read sends no
// VERIFY, and which DF it is sent in, is measured against the bound driver.

namespace {

using LibreSCRS::OpenSc::PinStateOutcome;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::Internal::PinCardFacts;

const char* const kSecondSuiteDriver = "srbeid2";

/// What the injected read answers for one PIN reference, and whom it was
/// asked about.
struct StateReads
{
    struct Answer
    {
        int rc = SC_SUCCESS;
        PinCardFacts facts;
    };
    std::vector<std::pair<int, Answer>> answers; ///< by PIN reference
    std::vector<PinId> asked;
};

StateReads stateReads;

int fakeReadPinState(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* /*pin*/, const PinId& id, PinCardFacts* facts,
                     ::pkcs15::SdoObject* /*object*/, LibreSCRS::OpenSc::CurrentDf* /*current*/)
{
    stateReads.asked.push_back(id);
    for (const auto& [reference, answer] : stateReads.answers) {
        if (reference != id.reference)
            continue;
        if (answer.rc == SC_SUCCESS)
            *facts = answer.facts;
        return answer.rc;
    }
    return SC_ERROR_OBJECT_NOT_FOUND;
}

/// A successful read: the tries left, the most tries, and whether the PIN is
/// in transport mode. An empty counter is one the card did not give.
StateReads::Answer readAs(std::optional<int> left, std::optional<int> max, bool transport = false)
{
    StateReads::Answer answer;
    answer.facts.retriesLeft = left;
    answer.facts.retriesMax = max;
    answer.facts.transport = transport;
    answer.facts.blocked = left == 0;
    return answer;
}

StateReads::Answer failedWith(int rc)
{
    StateReads::Answer answer;
    answer.rc = rc;
    return answer;
}

sc_path_t pathOf(std::initializer_list<std::uint8_t> bytes)
{
    sc_path_t path{};
    std::copy(bytes.begin(), bytes.end(), path.value);
    path.len = bytes.size();
    path.type = SC_PATH_TYPE_PATH;
    return path;
}

/// Three PINs as a card of the second suite lists them: the user PIN and the
/// unblocking PIN of the whole card, and the signature PIN of its own DF.
/// What the directory objects hold differs from every answer a case scripts.
struct ThreePinCard
{
    ThreePinCard()
    {
        userInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
        userInfo.attrs.pin.reference = 0x86;
        userInfo.attrs.pin.min_length = 4;
        userInfo.attrs.pin.max_length = 10;
        userInfo.tries_left = 2;
        userInfo.max_tries = 4;
        userInfo.logged_in = SC_PIN_STATE_LOGGED_OUT;

        signInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_LOCAL;
        signInfo.attrs.pin.reference = 0x92;
        signInfo.attrs.pin.min_length = 6;
        signInfo.attrs.pin.max_length = 10;
        signInfo.path = pathOf({0x3F, 0x00, 0x0D, 0xF5});
        signInfo.tries_left = -1;
        signInfo.max_tries = 0;
        signInfo.logged_in = SC_PIN_STATE_UNKNOWN;

        pukInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN;
        pukInfo.attrs.pin.reference = 0x93;
        pukInfo.attrs.pin.min_length = 8;
        pukInfo.attrs.pin.max_length = 8;
        pukInfo.tries_left = 5;
        pukInfo.max_tries = 5;
        pukInfo.logged_in = SC_PIN_STATE_UNKNOWN;
        pukInfo.auth_id.value[0] = 0x03;
        pukInfo.auth_id.len = 1;
        user.auth_id.value[0] = 0x03; // protected by the unblocking PIN's object
        user.auth_id.len = 1;
    }

    /// The three fields a state query of the library would write.
    struct Held
    {
        int triesLeft, maxTries, loggedIn;
        bool operator==(const Held&) const = default;
    };
    std::vector<Held> held() const
    {
        std::vector<Held> all;
        for (const sc_pkcs15_auth_info* info : {&userInfo, &signInfo, &pukInfo})
            all.push_back({info->tries_left, info->max_tries, info->logged_in});
        return all;
    }

    /// The states of the three PINs, asked through the injected read.
    std::vector<PinStateOutcome> read(const char* driver = kSecondSuiteDriver)
    {
        return LibreSCRS::OpenSc::readPinStates(p15card, objs, 3, driver, &fakeReadPinState);
    }

    /// The records for @p states.
    std::vector<PinStatusEntry> list(std::span<const PinStateOutcome> states, const char* driver = kSecondSuiteDriver)
    {
        return LibreSCRS::OpenSc::buildPinStatusEntries(p15card, objs, 3, driver, {}, states);
    }

    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info userInfo{}, signInfo{}, pukInfo{};
    sc_pkcs15_object user = makeAuthObject("User PIN", userInfo);
    sc_pkcs15_object sign = makeAuthObject("Signature PIN", signInfo);
    sc_pkcs15_object puk = makeAuthObject("PUK", pukInfo);
    sc_pkcs15_object* objs[3] = {&user, &sign, &puk};
};

const PinId kUserPin{0x86, PinScope::Global, {}};
const PinId kSignPin{0x92, PinScope::Df, {0x0D, 0xF5}};
const PinId kPuk{0x93, PinScope::Global, {}};

/// The three records of @ref ThreePinCard as the plugin gives them on a row
/// that reads state from the card when the card was not asked. The change
/// offers follow the rule that no PIN offers a change there, since the
/// command for it needs what only the read gives; the rest was recorded, and
/// all of it confirmed by a run of the five-argument form over the plugin
/// that refuses a PIN change there without a read.
void expectAsRecordedWithoutARead(const std::vector<PinStatusEntry>& entries)
{
    ASSERT_EQ(entries.size(), 3u);
    struct Recorded
    {
        const char* label;
        PinId id;
        PinKind kind;
        std::optional<int> retriesLeft;
        std::optional<int> retriesMax;
        bool canChange;
        std::optional<std::size_t> minLength, maxLength;
    };
    const Recorded recorded[] = {
        {"User PIN", kUserPin, PinKind::UserPin, 2, 3, false, 4, 10},
        {"Signature PIN", kSignPin, PinKind::SignPin, std::nullopt, 3, false, 6, 10},
        {"PUK", kPuk, PinKind::Puk, 5, 5, false, 8, 8},
    };
    for (std::size_t i = 0; i < 3; ++i) {
        SCOPED_TRACE(recorded[i].label);
        const auto& entry = entries[i];
        EXPECT_EQ(entry.label, recorded[i].label);
        EXPECT_EQ(entry.id, recorded[i].id);
        EXPECT_EQ(entry.kind, recorded[i].kind);
        EXPECT_EQ(entry.state, PinState::Operational);
        EXPECT_EQ(entry.retriesLeft, recorded[i].retriesLeft);
        EXPECT_EQ(entry.retriesMax, recorded[i].retriesMax);
        EXPECT_EQ(entry.canChange, recorded[i].canChange);
        EXPECT_FALSE(entry.activatable);
        EXPECT_FALSE(entry.unblockable);
        EXPECT_FALSE(entry.unblockedBy.has_value());
        EXPECT_EQ(entry.unblockStyle, UnblockStyle::Unknown);
        EXPECT_EQ(entry.recovery, PinRecovery::Unknown);
        EXPECT_FALSE(entry.probeSafe);
        EXPECT_FALSE(entry.unblocksLeft.has_value());
        EXPECT_FALSE(entry.usesLeft.has_value());
        EXPECT_FALSE(entry.usesMax.has_value());
        EXPECT_EQ(entry.minLength, recorded[i].minLength);
        EXPECT_EQ(entry.maxLength, recorded[i].maxLength);
        EXPECT_FALSE(entry.blockedGuidance.has_value());
        EXPECT_TRUE(entry.protects.empty());
    }
}

} // namespace

// What the card said is the record: the state and the counters are the
// answer's, not the directory's. A signature PIN in transport mode is listed
// as such, and offers a change and leaving that mode.
TEST(OpenscCardState, ReadStateBecomesTheRecord)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, readAs(3, 3)}, {0x92, readAs(3, 3, true)}, {0x93, readAs(0, 3)}};

    const auto states = card.read();
    ASSERT_EQ(states.size(), 3u);
    for (const auto& state : states)
        EXPECT_EQ(state.kind, PinStateOutcome::Kind::Read);
    // Each PIN is asked about under the id its record carries, the PINs of
    // one DF together: the two of the master file, then the signature PIN.
    EXPECT_EQ(stateReads.asked, (std::vector<PinId>{kUserPin, kPuk, kSignPin}));

    const auto entries = card.list(states);
    ASSERT_EQ(entries.size(), 3u);

    EXPECT_EQ(entries[0].state, PinState::Operational);
    EXPECT_EQ(entries[0].retriesLeft, 3);
    EXPECT_EQ(entries[0].retriesMax, 3);
    EXPECT_TRUE(entries[0].canChange);

    EXPECT_EQ(entries[1].state, PinState::Transport);
    EXPECT_EQ(entries[1].retriesLeft, 3);
    EXPECT_EQ(entries[1].retriesMax, 3);
    // A read without the PIN's object proves nothing of its conditions: the
    // change and leaving transport mode are the row's offer, for the PIN of
    // the signature DF.
    EXPECT_EQ(entries[1].kind, PinKind::SignPin);
    EXPECT_TRUE(entries[1].canChange);
    EXPECT_TRUE(entries[1].activatable);

    EXPECT_EQ(entries[2].state, PinState::Blocked);
    EXPECT_EQ(entries[2].retriesLeft, 0);
    EXPECT_EQ(entries[2].retriesMax, 3);

    // Without a length from the card, the directory's; the ids the table's.
    EXPECT_EQ(entries[0].minLength, 4u);
    EXPECT_EQ(entries[1].maxLength, 10u);
    EXPECT_EQ(entries[1].id, kSignPin);
    for (const auto& entry : entries) {
        EXPECT_FALSE(entry.probeSafe) << entry.label;
        EXPECT_FALSE(entry.unblockable) << entry.label;
    }
}

// A read that failed says nothing, and the counter the directory object
// holds is not put in its place: the state is unknown, the tries left are
// empty, and the most tries are the family row's for that kind of PIN -- what
// the other plugin publishes for a PIN it could not read.
TEST(OpenscCardState, AFailedReadIsNotRead)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, failedWith(SC_ERROR_CARD_CMD_FAILED)}};

    const auto states = card.read();
    ASSERT_EQ(states.size(), 3u);
    EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Failed);

    const auto entries = card.list(states);
    ASSERT_EQ(entries.size(), 3u);
    const auto* row =
        LibreSCRS::Plugin::Internal::findFamilyQuirks(LibreSCRS::Plugin::Internal::FamilyId::AppletSuiteGen2);
    ASSERT_NE(row, nullptr);

    EXPECT_EQ(entries[0].state, PinState::Unknown);
    EXPECT_FALSE(entries[0].retriesLeft.has_value()) << "the directory object holds 2";
    // The row's own value; that the other plugin publishes the same is held where both list one card.
    EXPECT_EQ(entries[0].retriesMax, 3);
    EXPECT_EQ(entries[0].retriesMax, row->retriesMax(PinKind::UserPin));
    EXPECT_EQ(entries[0].minLength, 4u);

    // The unblocking PIN was not asked after that failure and reads the same way.
    EXPECT_EQ(entries[2].state, PinState::Unknown);
    EXPECT_FALSE(entries[2].retriesLeft.has_value()) << "the directory object holds 5";
    EXPECT_EQ(entries[2].retriesMax, 5);
    EXPECT_EQ(entries[2].retriesMax, row->retriesMax(PinKind::Puk));
}

// The directory object of a PIN whose read failed may hold a counter of
// zero. That is not the card's word in this call: the PIN is not called
// blocked.
TEST(OpenscCardState, AFailedReadDoesNotCallAnExhaustedDirectoryCounterBlocked)
{
    ThreePinCard card;
    card.userInfo.tries_left = 0;
    card.pukInfo.tries_left = 0;
    stateReads = {};
    stateReads.answers = {{0x86, failedWith(SC_ERROR_CARD_CMD_FAILED)}};

    const auto states = card.read();
    ASSERT_EQ(states.size(), 3u);
    EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Failed);
    EXPECT_EQ(states[2].kind, PinStateOutcome::Kind::Failed);

    const auto entries = card.list(states);
    ASSERT_EQ(entries.size(), 3u);
    for (const std::size_t i : {std::size_t{0}, std::size_t{2}}) {
        EXPECT_EQ(entries[i].state, PinState::Unknown) << entries[i].label;
        EXPECT_FALSE(entries[i].retriesLeft.has_value()) << entries[i].label;
    }
    // The same objects, not asked about, do read as blocked.
    const auto unasked = card.list({});
    ASSERT_EQ(unasked.size(), 3u);
    EXPECT_EQ(unasked[0].state, PinState::Blocked);
    EXPECT_EQ(unasked[2].state, PinState::Blocked);
}

// Nor is a "must be changed" signal the directory object holds passed on for
// a PIN whose read failed.
TEST(OpenscCardState, AFailedReadDoesNotPassOnTheDirectorysChangeSignal)
{
    ThreePinCard card;
    card.userInfo.logged_in = SC_PIN_STATE_LOGGED_OUT | SC_PIN_STATE_NEEDS_CHANGE;
    card.signInfo.logged_in = SC_PIN_STATE_NEEDS_CHANGE;
    stateReads = {};
    stateReads.answers = {{0x86, failedWith(SC_ERROR_CARD_CMD_FAILED)}};

    const auto states = card.read();
    ASSERT_EQ(states.size(), 3u);
    const auto entries = card.list(states);
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(entries[0].state, PinState::Unknown);
    EXPECT_EQ(entries[1].state, PinState::Unknown);

    // The same objects, not asked about, do carry the signal.
    const auto unasked = card.list({});
    ASSERT_EQ(unasked.size(), 3u);
    EXPECT_EQ(unasked[0].state, PinState::NeedsChange);
    EXPECT_EQ(unasked[1].state, PinState::NeedsChange);
}

// Only a failure that came from the card ends the reads. An object that
// cannot be asked about at all -- it is not a PIN, or its reference is not
// one byte -- is not asked, reads as not read, and the PINs after it are
// asked all the same.
TEST(OpenscCardState, AnObjectThatCannotBeAskedAboutDoesNotEndTheReads)
{
    struct Variant
    {
        const char* name;
        unsigned int authType;
        int reference;
    };
    for (const Variant& variant : {Variant{"not a PIN", SC_PKCS15_PIN_AUTH_TYPE_BIOMETRIC, 0x86},
                                   Variant{"reference of more than a byte", SC_PKCS15_PIN_AUTH_TYPE_PIN, 0x186}}) {
        SCOPED_TRACE(variant.name);
        ThreePinCard card;
        card.userInfo.auth_type = variant.authType;
        card.userInfo.attrs.pin.reference = variant.reference;
        stateReads = {};
        // A read that would fail, were the object asked about.
        stateReads.answers = {{0x86, failedWith(SC_ERROR_INVALID_DATA)}, {0x92, readAs(3, 3)}, {0x93, readAs(5, 5)}};

        const auto states = card.read();
        EXPECT_EQ(stateReads.asked, (std::vector<PinId>{kSignPin, kPuk}));
        ASSERT_EQ(states.size(), 3u);
        EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Failed);
        EXPECT_EQ(states[1].kind, PinStateOutcome::Kind::Read);
        EXPECT_EQ(states[2].kind, PinStateOutcome::Kind::Read);

        const auto entries = card.list(states);
        ASSERT_EQ(entries.size(), 3u);
        EXPECT_EQ(entries[0].state, PinState::Unknown);
        EXPECT_FALSE(entries[0].retriesLeft.has_value());
        EXPECT_EQ(entries[2].retriesLeft, 5);
    }
}

// One read the card failed is most often a channel that is gone: the PINs
// after it are not asked, and read as failed.
TEST(OpenscCardState, TheFirstFailureStopsTheRest)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, failedWith(SC_ERROR_CARD_RESET)}, {0x92, readAs(3, 3)}, {0x93, readAs(5, 5)}};

    const auto states = card.read();
    EXPECT_EQ(stateReads.asked, (std::vector<PinId>{kUserPin}));
    ASSERT_EQ(states.size(), 3u);
    for (const auto& state : states)
        EXPECT_EQ(state.kind, PinStateOutcome::Kind::Failed);
}

// A PIN the card says is not active is not a failure and does not end the
// reads; it is left out of the list.
TEST(OpenscCardState, AnInactivePinIsNotListed)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, readAs(3, 3)}, {0x92, failedWith(SC_ERROR_REF_DATA_NOT_USABLE)}, {0x93, readAs(5, 5)}};

    const auto states = card.read();
    EXPECT_EQ(stateReads.asked.size(), 3u);
    ASSERT_EQ(states.size(), 3u);
    EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Read);
    EXPECT_EQ(states[1].kind, PinStateOutcome::Kind::Inactive);
    EXPECT_EQ(states[2].kind, PinStateOutcome::Kind::Read);

    const auto entries = card.list(states);
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].id, kUserPin);
    EXPECT_EQ(entries[1].id, kPuk);
    EXPECT_EQ(entries[1].retriesLeft, 5);
}

// No other row is asked: the same query there is a VERIFY, or nothing at all.
TEST(OpenscCardState, OnlyARowThatReadsStateFromTheCardIsAsked)
{
    for (const char* driver : {"PIV-II", "srbeid", "no-such-driver", static_cast<const char*>(nullptr)}) {
        SCOPED_TRACE(driver ? driver : "(no driver)");
        ThreePinCard card;
        stateReads = {};
        stateReads.answers = {{0x86, readAs(3, 3)}, {0x92, readAs(3, 3)}, {0x93, readAs(5, 5)}};

        const auto states = card.read(driver);
        EXPECT_TRUE(stateReads.asked.empty());
        EXPECT_TRUE(states.empty());
        EXPECT_EQ(card.list(states, driver),
                  LibreSCRS::OpenSc::buildPinStatusEntries(card.p15card, card.objs, 3, driver, {}));
    }
}

// What the card said goes into the records of that call and nowhere else:
// the three fields of each directory object that a state query of the
// library would overwrite are, after a read that succeeded and after one
// that failed, what they were.
TEST(OpenscCardState, AReadLeavesThePkcs15ObjectAsItWas)
{
    ThreePinCard card;
    const auto before = card.held();

    stateReads = {};
    stateReads.answers = {{0x86, readAs(1, 3, true)}, {0x92, readAs(1, 3, true)}, {0x93, readAs(0, 3)}};
    const auto read = card.read();
    ASSERT_EQ(read.size(), 3u);
    EXPECT_EQ(read[0].kind, PinStateOutcome::Kind::Read);
    (void)card.list(read);
    EXPECT_EQ(card.held(), before);

    stateReads = {};
    stateReads.answers = {{0x86, failedWith(SC_ERROR_CARD_CMD_FAILED)}};
    const auto failed = card.read();
    ASSERT_EQ(failed.size(), 3u);
    EXPECT_EQ(failed[0].kind, PinStateOutcome::Kind::Failed);
    (void)card.list(failed);
    EXPECT_EQ(card.held(), before);
}

// A listing without a read, after one that read the card, gives the records of
// the listing before the read, field for field: nothing the read learned is
// left behind to come out later as if it were current.
TEST(OpenscCardState, AListingWithoutAReadAfterAReadIsAsBefore)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, readAs(1, 3, true)}, {0x92, readAs(1, 3, true)}, {0x93, readAs(1, 3, true)}};

    const auto first = card.list({});
    ASSERT_EQ(first.size(), 3u);

    const auto withARead = card.list(card.read());
    ASSERT_EQ(withARead.size(), 3u);
    EXPECT_EQ(stateReads.asked.size(), 3u);
    for (std::size_t i = 0; i < 3; ++i) {
        // The read did change the records of its own call.
        EXPECT_EQ(withARead[i].state, PinState::Transport) << i;
        EXPECT_EQ(withARead[i].retriesLeft, 1) << i;
        EXPECT_NE(withARead[i], first[i]) << i;
    }

    const auto after = card.list({});
    ASSERT_EQ(after.size(), 3u);
    for (std::size_t i = 0; i < 3; ++i)
        EXPECT_EQ(after[i], first[i]) << i;
    expectAsRecordedWithoutARead(after);
}

// A local PIN whose record carries no path lives in the application's DF.
// Where the card gave no such DF there is no place to ask in: that PIN is
// not asked, reads as not read, and -- the card was never asked -- the PINs
// after it are asked all the same.
TEST(OpenscCardState, WithoutAnApplicationDfSuchAPinIsNotAsked)
{
    sc_pkcs15_card_t p15card{}; // no application file
    sc_pkcs15_auth_info localInfo{};
    localInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_LOCAL;
    localInfo.attrs.pin.reference = 0x92;
    localInfo.tries_left = 3;
    sc_pkcs15_auth_info globalInfo{};
    globalInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    globalInfo.attrs.pin.reference = 0x86;
    globalInfo.tries_left = 3;
    sc_pkcs15_object local = makeAuthObject("Local PIN", localInfo);
    sc_pkcs15_object global = makeAuthObject("User PIN", globalInfo);
    sc_pkcs15_object* objs[] = {&local, &global};

    stateReads = {};
    stateReads.answers = {{0x92, readAs(2, 3)}, {0x86, readAs(1, 3)}};
    const auto states = LibreSCRS::OpenSc::readPinStates(p15card, objs, 2, kSecondSuiteDriver, &fakeReadPinState);

    EXPECT_EQ(stateReads.asked, (std::vector<PinId>{kUserPin}));
    ASSERT_EQ(states.size(), 2u);
    EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Failed);
    EXPECT_EQ(states[1].kind, PinStateOutcome::Kind::Read);

    const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(p15card, objs, 2, kSecondSuiteDriver, {}, states);
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].id, (PinId{0x92, PinScope::Application, {}}));
    EXPECT_EQ(entries[0].state, PinState::Unknown);
    EXPECT_FALSE(entries[0].retriesLeft.has_value());
    EXPECT_EQ(entries[1].state, PinState::Operational);
    EXPECT_EQ(entries[1].retriesLeft, 1);

    // With the application's DF known the same PIN is asked.
    sc_file_t application{};
    application.path = pathOf({0x3F, 0x00, 0x50, 0x15});
    p15card.file_app = &application;
    stateReads.asked.clear();
    const auto withADf = LibreSCRS::OpenSc::readPinStates(p15card, objs, 2, kSecondSuiteDriver, &fakeReadPinState);
    EXPECT_EQ(stateReads.asked.size(), 2u);
    ASSERT_EQ(withADf.size(), 2u);
    EXPECT_EQ(withADf[0].kind, PinStateOutcome::Kind::Read);
}

// A reference that names no PIN object of the card's own numbering -- the
// card access number -- is known not to be one before anything is sent: it
// is not asked, reads as not read, and the PINs after it are asked all the
// same. The read itself refuses such a reference too, as here.
TEST(OpenscCardState, TheAccessNumberIsNotAskedAndTheReadsGoOn)
{
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info accessInfo{};
    accessInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    accessInfo.attrs.pin.reference = 0x02;
    sc_pkcs15_auth_info userInfo{};
    userInfo.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
    userInfo.attrs.pin.reference = 0x86;
    userInfo.tries_left = 3;
    sc_pkcs15_object access = makeAuthObject("Access number", accessInfo);
    sc_pkcs15_object user = makeAuthObject("User PIN", userInfo);
    sc_pkcs15_object* objs[] = {&access, &user};

    stateReads = {};
    stateReads.answers = {{0x02, failedWith(SC_ERROR_NOT_SUPPORTED)}, {0x86, readAs(2, 3)}};
    const auto states = LibreSCRS::OpenSc::readPinStates(p15card, objs, 2, kSecondSuiteDriver, &fakeReadPinState);

    EXPECT_EQ(stateReads.asked, (std::vector<PinId>{kUserPin}));
    ASSERT_EQ(states.size(), 2u);
    EXPECT_EQ(states[0].kind, PinStateOutcome::Kind::Failed);
    EXPECT_EQ(states[1].kind, PinStateOutcome::Kind::Read);
}

// A card may keep no counter for a PIN and still say it is in transport
// mode: that is a read, and the counters stay empty rather than the row's.
TEST(OpenscCardState, AReadWithoutCountersIsStillRead)
{
    ThreePinCard card;
    stateReads = {};
    stateReads.answers = {{0x86, readAs(3, 3)}, {0x92, readAs(std::nullopt, std::nullopt, true)}, {0x93, readAs(5, 5)}};

    const auto entries = card.list(card.read());
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(entries[1].state, PinState::Transport);
    EXPECT_FALSE(entries[1].retriesLeft.has_value());
    EXPECT_FALSE(entries[1].retriesMax.has_value());
    EXPECT_TRUE(entries[1].canChange);
    EXPECT_TRUE(entries[1].activatable);
}

// A signature PIN the directory says was never set, whose own object could not
// be read: listed in transport mode, without a counter.
TEST(OpenscCardState, AnUnreadSignaturePinThatWasNeverSetIsInTransport)
{
    ThreePinCard card;
    card.signInfo.attrs.pin.flags &= ~static_cast<unsigned int>(SC_PKCS15_PIN_FLAG_INITIALIZED);
    card.signInfo.tries_left = 2;
    stateReads = {};
    stateReads.answers = {{0x86, readAs(3, 3)}, {0x92, failedWith(SC_ERROR_CARD_CMD_FAILED)}, {0x93, readAs(5, 5)}};

    const auto entries = card.list(card.read());
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(entries[1].kind, PinKind::SignPin);
    EXPECT_EQ(entries[1].state, PinState::Transport);
    EXPECT_FALSE(entries[1].retriesLeft.has_value());
    EXPECT_TRUE(entries[1].activatable);
}

// The form every caller had before takes no answers of the card and gives
// what it gave: the values below were recorded from it over the unchanged
// plugin.
TEST(OpenscCardState, TheFiveArgumentFormIsTodaysPath)
{
    ThreePinCard card;
    expectAsRecordedWithoutARead(
        LibreSCRS::OpenSc::buildPinStatusEntries(card.p15card, card.objs, 3, kSecondSuiteDriver, {}));
}

namespace {

/// What the card answers to a question about a PIN, and how often it was asked.
struct TriesAnswer
{
    static inline int rc = SC_SUCCESS;
    static inline int tries = -1;
    static inline int state = SC_PIN_STATE_LOGGED_OUT;
    static inline int asked = 0;

    static int answer(sc_pkcs15_card_t*, sc_pkcs15_object_t* object)
    {
        ++asked;
        if (rc == SC_SUCCESS) {
            auto& info = *static_cast<sc_pkcs15_auth_info_t*>(object->data);
            info.tries_left = tries;
            info.logged_in = state;
        }
        return rc;
    }
};

/// A session over one PIN bound with three tries left, on a CardEdge card.
struct OnePinSession
{
    OnePinSession()
    {
        TriesAnswer::rc = SC_SUCCESS;
        TriesAnswer::asked = 0;
        info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
        info.attrs.pin.reference = 0x80;
        info.tries_left = 3;
        object = makeAuthObject("PIN", info);
        card.caps = SC_CARD_CAP_ISO7816_PIN_INFO;
        driver.short_name = "srbeid";
        card.driver = &driver;
        p15card.card = &card;
        p15card.obj_list = &object;
        session.p15card = &p15card;
        session.card = &card;
        sources.refreshPinInfo = &TriesAnswer::answer;
    }
    ~OnePinSession()
    {
        session.p15card = nullptr; // not libopensc's to free
        session.card = nullptr;
    }

    /// The count the PIN list gives after the card answers @p tries.
    std::optional<int> listedAfter(int tries, int state = SC_PIN_STATE_LOGGED_OUT)
    {
        TriesAnswer::tries = tries;
        TriesAnswer::state = state;
        const auto entries = LibreSCRS::OpenSc::pinListOf(session, sources);
        EXPECT_EQ(entries.size(), 1U);
        return entries.empty() ? std::nullopt : entries.front().retriesLeft;
    }
    std::optional<int> listedWhileVerified()
    {
        return listedAfter(-1, SC_PIN_STATE_LOGGED_IN);
    }

    sc_pkcs15_auth_info info{};
    sc_pkcs15_object object{};
    sc_card_driver_t driver{};
    sc_card_t card{};
    sc_pkcs15_card_t p15card{};
    LibreSCRS::OpenSc::OpenSCSession session;
    LibreSCRS::OpenSc::KeyTableSources sources;
};

} // namespace

TEST(OpenscTriesLeft, AnAcceptedPinKeepsItsCount)
{
    OnePinSession pin;
    EXPECT_EQ(pin.listedAfter(3), 3);
    pin.info.tries_left = -1; // what libopensc leaves after an accepted PIN
    EXPECT_EQ(pin.listedWhileVerified(), 3);
    EXPECT_EQ(pin.listedWhileVerified(), 3);
}

TEST(OpenscTriesLeft, AnAcceptedPinAfterAWrongOneIsBackAtTheHighestCount)
{
    OnePinSession pin;
    EXPECT_EQ(pin.listedAfter(3), 3);
    EXPECT_EQ(pin.listedAfter(2), 2);
    EXPECT_EQ(pin.listedWhileVerified(), 3);
}

TEST(OpenscTriesLeft, TriesSpentElsewhereAreSeen)
{
    OnePinSession pin;
    EXPECT_EQ(pin.listedAfter(1), 1);
    EXPECT_EQ(pin.listedAfter(0), 0);
    EXPECT_EQ(LibreSCRS::OpenSc::pinListOf(pin.session, pin.sources).front().state, PinState::Blocked);
}

TEST(OpenscTriesLeft, NoCountIsMadeUp)
{
    OnePinSession pin;
    pin.info.tries_left = -1;
    EXPECT_EQ(pin.listedWhileVerified(), std::nullopt);
    // No count and no word that the PIN is verified is no count.
    EXPECT_EQ(pin.listedAfter(3), 3);
    EXPECT_EQ(pin.listedAfter(-1), std::nullopt);
}

TEST(OpenscTriesLeft, AFailedQuestionLeavesTheObject)
{
    OnePinSession pin;
    TriesAnswer::rc = SC_ERROR_TRANSMIT_FAILED;
    EXPECT_EQ(pin.listedAfter(1), 3);
    pin.info.tries_left = -1;
    EXPECT_EQ(pin.listedAfter(1), std::nullopt);
    EXPECT_EQ(TriesAnswer::asked, 2);
}

TEST(OpenscTriesLeft, OnlyAUserPinOnACardThatAllowsItIsAskedAbout)
{
    for (const unsigned int flag : {SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN, SC_PKCS15_PIN_FLAG_SO_PIN}) {
        OnePinSession pin;
        pin.info.attrs.pin.flags |= flag;
        EXPECT_EQ(pin.listedAfter(1), 3);
        EXPECT_EQ(TriesAnswer::asked, 0);
    }
    OnePinSession undeclared;
    undeclared.card.caps = 0;
    EXPECT_EQ(undeclared.listedAfter(1), 3);
    EXPECT_EQ(TriesAnswer::asked, 0);

    // Not a family whose count is known to be readable, and not one that has
    // it in the card's own objects.
    for (const char* name : {"coolkey", kSecondSuiteDriver}) {
        OnePinSession other;
        other.driver.short_name = name;
        TriesAnswer::tries = 1;
        (void)LibreSCRS::OpenSc::pinListOf(other.session, other.sources);
        EXPECT_EQ(TriesAnswer::asked, 0) << name;
    }
}

TEST(OpenscTriesLeft, AVerifiedPinTheDriverRemembersGetsNoCount)
{
    // The PIV driver answers from memory while a wrong change spends tries.
    OnePinSession pin;
    pin.driver.short_name = "PIV-II";
    EXPECT_EQ(pin.listedAfter(3), 3);
    EXPECT_EQ(pin.listedAfter(2), 2);
    EXPECT_EQ(pin.listedWhileVerified(), std::nullopt);
}

TEST(OpenscTriesLeft, OnlyACountTheCardGaveIsKept)
{
    OnePinSession pin; // bound with a count of three nobody asked the card for
    EXPECT_EQ(pin.listedAfter(2), 2);
    EXPECT_EQ(pin.listedWhileVerified(), 2);
}

TEST(OpenscTriesLeft, ARefusedChangeDropsTheCountOfAPinThatStaysVerified)
{
    OnePinSession pin;
    EXPECT_EQ(pin.listedAfter(3), 3);
    EXPECT_EQ(pin.listedWhileVerified(), 3);
    const auto rows = LibreSCRS::OpenSc::pinListOf(pin.session, pin.sources);
    ASSERT_EQ(rows.size(), 1U);
    const auto refuse = [](sc_pkcs15_card_t*, sc_pkcs15_object_t*, const unsigned char*, std::size_t,
                           const unsigned char*, std::size_t) { return int{SC_ERROR_PIN_CODE_INCORRECT}; };
    const auto result = LibreSCRS::OpenSc::changePinOfSession(
        pin.session, rows.front().id, LibreSCRS::Secure::String{std::string{"1111"}},
        LibreSCRS::Secure::String{std::string{"2222"}}, refuse, &TriesAnswer::answer);
    EXPECT_NE(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);
    EXPECT_EQ(pin.listedWhileVerified(), std::nullopt);
}

TEST(OpenscTriesLeft, ACardOutOfReachIsAskedNothingMore)
{
    OnePinSession pin;
    sc_pkcs15_auth_info second = pin.info;
    second.attrs.pin.reference = 0x81;
    sc_pkcs15_object secondObject = makeAuthObject("PIN2", second);
    pin.object.next = &secondObject;
    TriesAnswer::rc = SC_ERROR_CARD_REMOVED;
    EXPECT_EQ(LibreSCRS::OpenSc::pinListOf(pin.session, pin.sources).size(), 2U);
    EXPECT_EQ(TriesAnswer::asked, 1);
}

// The DF a path names, in the form both plugins compare. A path from the
// root drops the root; one from the application (3FFF) and the application's
// identifier alone are the application's DF; any other path is kept as it is
// written. An identifier of another application, and a path from an
// application the card gave no DF for, place nothing.
TEST(OpenscDfBelowRoot, PlacesWhatItCanAndNothingElse)
{
    using Bytes = std::vector<std::uint8_t>;
    const std::array<std::uint8_t, 12> aid = {0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
    sc_file_t application{};
    application.path.len = 4;
    const std::array<std::uint8_t, 4> applicationPath = {0x3F, 0x00, 0x50, 0x15};
    std::copy(applicationPath.begin(), applicationPath.end(), application.path.value);
    sc_app_info_t app{};
    std::copy(aid.begin(), aid.end(), app.ddo.aid.value);
    app.ddo.aid.len = aid.size();
    sc_pkcs15_card_t p15card{};
    p15card.file_app = &application;
    p15card.app = &app;

    const auto pathOf = [](std::initializer_list<std::uint8_t> bytes) {
        sc_path_t path{};
        std::copy(bytes.begin(), bytes.end(), path.value);
        path.len = bytes.size();
        return path;
    };
    using LibreSCRS::OpenSc::dfBelowRoot;
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({})), std::optional<Bytes>{Bytes{}});
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x3F, 0x00})), std::optional<Bytes>{Bytes{}});
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x3F, 0x00, 0x0D, 0xF5})), (std::optional<Bytes>{Bytes{0x0D, 0xF5}}));
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x3F, 0xFF, 0x44, 0x08})),
              (std::optional<Bytes>{Bytes{0x50, 0x15, 0x44, 0x08}}));
    // A relative path is kept as it is written, as the PKCS#15 plugin keeps it.
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x0D, 0xF5})), (std::optional<Bytes>{Bytes{0x0D, 0xF5}}));
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x50, 0x15, 0x0D, 0xF5})),
              (std::optional<Bytes>{Bytes{0x50, 0x15, 0x0D, 0xF5}}));

    sc_path_t byIdentifier{};
    std::copy(aid.begin(), aid.end(), byIdentifier.aid.value);
    byIdentifier.aid.len = aid.size();
    EXPECT_EQ(dfBelowRoot(p15card, byIdentifier), (std::optional<Bytes>{Bytes{0x50, 0x15}}));
    byIdentifier.aid.value[aid.size() - 1] ^= 0x01;
    EXPECT_EQ(dfBelowRoot(p15card, byIdentifier), std::nullopt) << "an identifier of another application";

    p15card.file_app = nullptr;
    EXPECT_EQ(dfBelowRoot(p15card, pathOf({0x3F, 0xFF, 0x44, 0x08})), std::nullopt)
        << "a path from an application the card gave no DF for";
}

namespace {

/// What the card says about one PIN of a layout.
enum class LayoutAnswer : std::uint8_t {
    Read,
    Refused,
    Inactive,
};

/// The answers of the card of @ref GroupedReadMatchesSequentialOnRefusals, by
/// PIN reference, and the references asked, in order.
struct LayoutReads
{
    std::map<int, LayoutAnswer> answers;
    std::vector<int> asked;
};

LayoutReads layoutReads;

int layoutReadPinState(sc_pkcs15_card_t* /*p15card*/, sc_pkcs15_object_t* /*pin*/, const PinId& id, PinCardFacts* facts,
                       ::pkcs15::SdoObject* object, LibreSCRS::OpenSc::CurrentDf* /*current*/)
{
    layoutReads.asked.push_back(id.reference);
    switch (layoutReads.answers.at(id.reference)) {
    case LayoutAnswer::Read:
        facts->retriesLeft = id.reference & 0x0F;
        facts->retriesMax = 3;
        if (object != nullptr) {
            object->type = ::pkcs15::kSdoTypePin;
        }
        return SC_SUCCESS;
    case LayoutAnswer::Inactive:
        if (object != nullptr) {
            object->type = ::pkcs15::kSdoTypePin;
        }
        return SC_ERROR_REF_DATA_NOT_USABLE;
    case LayoutAnswer::Refused:
        break;
    }
    return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
}

/// The outcomes read the card one PIN after the other, in the order of the
/// table: the first failure ends the reads, and the PINs after it are Failed
/// without a command.
std::vector<PinStateOutcome> readInTableOrder(const sc_pkcs15_card_t& card, sc_pkcs15_object_t* const* objs, int n)
{
    std::vector<PinStateOutcome> outcomes;
    bool failed = false;
    for (const auto& row : LibreSCRS::OpenSc::pinTableOf(card, objs, n)) {
        PinStateOutcome& outcome = outcomes.emplace_back();
        outcome.kind = PinStateOutcome::Kind::Failed;
        if (failed)
            continue;
        PinCardFacts facts;
        ::pkcs15::SdoObject object;
        const int rc = layoutReadPinState(nullptr, row.object, row.id, &facts, &object, nullptr);
        if (object.type != 0)
            outcome.object = object;
        if (rc == SC_SUCCESS) {
            outcome.kind = PinStateOutcome::Kind::Read;
            outcome.facts = facts;
        } else if (rc == SC_ERROR_REF_DATA_NOT_USABLE) {
            outcome.kind = PinStateOutcome::Kind::Inactive;
        } else {
            failed = true;
        }
    }
    return outcomes;
}

/// What the key table takes from the outcomes: the PINs that are not active,
/// and whether every PIN answered, on which keeping the table depends.
struct TableView
{
    std::vector<int> inactive;
    bool everyPinAnswered = true;
    bool operator==(const TableView&) const = default;
};

TableView tableViewOf(const std::vector<PinStateOutcome>& outcomes, const std::vector<int>& references)
{
    TableView view;
    for (std::size_t i = 0; i < outcomes.size(); ++i) {
        if (outcomes[i].kind == PinStateOutcome::Kind::Inactive)
            view.inactive.push_back(references[i]);
        else if (outcomes[i].kind == PinStateOutcome::Kind::Failed)
            view.everyPinAnswered = false;
    }
    return view;
}

} // namespace

// Every placement of one to four PINs over three DFs, with a refusal at any
// one of them or none, and a PIN that is not active at any one of them or
// none: what the reads give is what reading the PINs one after the other in
// the order of the table gives, whatever order the card is asked in.
TEST(OpenscCardState, GroupedReadMatchesSequentialOnRefusals)
{
    const std::vector<std::vector<std::uint8_t>> dfs = {
        {0x3F, 0x00}, {0x3F, 0x00, 0x0D, 0xF5}, {0x3F, 0x00, 0x50, 0x15}};
    std::size_t cases = 0;
    for (int n = 1; n <= 4; ++n) {
        int placements = 1;
        for (int i = 0; i < n; ++i)
            placements *= static_cast<int>(dfs.size());
        for (int placement = 0; placement < placements; ++placement) {
            for (int refused = -1; refused < n; ++refused) {
                for (int inactive = -1; inactive < n; ++inactive) {
                    if (refused >= 0 && refused == inactive)
                        continue;
                    std::vector<sc_pkcs15_auth_info> infos(static_cast<std::size_t>(n));
                    std::vector<sc_pkcs15_object> objects(static_cast<std::size_t>(n));
                    std::vector<sc_pkcs15_object*> objs;
                    std::vector<int> references;
                    layoutReads = {};
                    int place = placement;
                    for (int i = 0; i < n; ++i) {
                        const auto& df = dfs[static_cast<std::size_t>(place % static_cast<int>(dfs.size()))];
                        place /= static_cast<int>(dfs.size());
                        auto& info = infos[static_cast<std::size_t>(i)];
                        info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
                        info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
                        info.attrs.pin.reference = 0x81 + i;
                        std::copy(df.begin(), df.end(), info.path.value);
                        info.path.len = df.size();
                        info.path.type = SC_PATH_TYPE_PATH;
                        objects[static_cast<std::size_t>(i)] = makeAuthObject("PIN", info);
                        objs.push_back(&objects[static_cast<std::size_t>(i)]);
                        references.push_back(info.attrs.pin.reference);
                        layoutReads.answers[info.attrs.pin.reference] =
                            i == refused ? LayoutAnswer::Refused
                                         : (i == inactive ? LayoutAnswer::Inactive : LayoutAnswer::Read);
                    }
                    SCOPED_TRACE(
                        std::format("{} PINs, placement {}, refused {}, inactive {}", n, placement, refused, inactive));
                    sc_pkcs15_card_t card{};
                    const auto expected = readInTableOrder(card, objs.data(), n);
                    layoutReads.asked.clear();
                    const auto grouped =
                        LibreSCRS::OpenSc::readPinStates(card, objs.data(), n, kSecondSuiteDriver, &layoutReadPinState);
                    ASSERT_EQ(grouped.size(), expected.size());
                    for (std::size_t i = 0; i < expected.size(); ++i) {
                        SCOPED_TRACE(std::format("PIN {}", i));
                        EXPECT_EQ(grouped[i].kind, expected[i].kind);
                        EXPECT_EQ(grouped[i].facts.retriesLeft, expected[i].facts.retriesLeft);
                        EXPECT_EQ(grouped[i].facts.retriesMax, expected[i].facts.retriesMax);
                        EXPECT_EQ(grouped[i].object.has_value(), expected[i].object.has_value());
                    }
                    EXPECT_EQ(tableViewOf(grouped, references), tableViewOf(expected, references));
                    // Each PIN is asked about once at most.
                    auto asked = layoutReads.asked;
                    std::ranges::sort(asked);
                    EXPECT_EQ(std::ranges::adjacent_find(asked), asked.end());
                    ++cases;
                }
            }
        }
    }
    EXPECT_GT(cases, 1000U) << "rig: the space was not walked";
}
