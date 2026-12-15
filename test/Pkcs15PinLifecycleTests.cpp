// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// pkcs15-plugin getPINList lifecycle classification + probeSafe gating,
// driven end-to-end (plugin .so via the registry, real PKCS15Card parser
// path) against a scripted PKCS#15 card behind the PCSCConnection
// transmit filter on a detached CardSession — no hardware, no PC/SC.
//
// The scripted card serves SELECT AID / SELECT FID / READ BINARY from a
// FID→bytes map and answers empty-VERIFY retry-counter probes from a
// per-reference script. Every APDU is recorded BY VALUE — assertions
// scan value snapshots only and never hold pointers into the filter's
// state across transmits.
//
// Non-consumption invariant: getPINList must never send a real VERIFY
// (INS 0x20 with data); the only permitted INS 0x20 form is the empty
// status probe, and only on probeSafe families.

#include "fixtures/appletsuitegen1_aodf_20260718.h"
#include "fixtures/appletsuitegen1_docp_20260721.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <session_access.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>

#include "fake_pcsc_connection.h"
#include "pkcs15_card.h"

#include "ScriptedPkcs15Card.h"
#include "ec_test_key.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection;
using LibreSCRS::SmartCard::AppletAid;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::detail::ChannelInjector;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::makeDetachedCardSession;
using LibreSCRS::TestSupport::certificateRecord;
using LibreSCRS::TestSupport::ecPrivateKeyRecordFor;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::makeEcTestKey;
using LibreSCRS::TestSupport::odfPointingAtAodf;
using LibreSCRS::TestSupport::pkcs15Aid;
using LibreSCRS::TestSupport::plainPinAodf;
using LibreSCRS::TestSupport::ScriptedPkcs15Card;
using LibreSCRS::TestSupport::tokenInfoWithLabel;

// ---------------------------------------------------------------------------
// Scripted PKCS#15 card (the transmit-funnel test double).
// ---------------------------------------------------------------------------

/// The shared scripted card with the 0DF5 DF on its path, the retry-counter
/// probe answered, and CHANGE REFERENCE DATA and the DOCP GET DATA scripted.
struct LifecycleCard : ScriptedPkcs15Card
{
    LifecycleCard()
    {
        selectableDfs = {0x3F00, 0x0DF5};
        answersRetryProbe = true;
    }

    /// GET DATA (ODD) DOCP answers: ORF (pinReference & 0x1F) → the raw
    /// DOCP TLV payload, returned with SW 9000. ORFs absent here answer
    /// 6A88 (readCounters sees a non-success SW and returns all-absent).
    std::map<std::uint8_t, std::vector<std::uint8_t>> docpByOrf;
    /// CHANGE REFERENCE DATA (INS 0x24) acceptance: the ONE P1 this double
    /// accepts (returns SW 9000 for); absent (the default) or any other P1
    /// answers 6A86 — the same "independently models acceptance, rejects
    /// wrong P1" anti-tautology technique as Pkcs15ResetRetryCounter's
    /// scripted doubles, applied at the plugin-funnel level.
    std::optional<std::uint8_t> acceptedChangeRefP1;

protected:
    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0x24) { // CHANGE REFERENCE DATA
            if (!acceptedChangeRefP1.has_value() || cmd.p1 != *acceptedChangeRefP1)
                return APDUResponse{{}, 0x6A, 0x86};
            return APDUResponse{{}, 0x90, 0x00};
        }

        if (cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF) { // GET DATA (ODD) — DOCP
            // Wire shape (apdu.cpp getDataDocp): data = 4D 08 70 06 BF 80 <orf> 02 62 80.
            if (cmd.data.size() < 7)
                return APDUResponse{{}, 0x6A, 0x88};
            const auto orf = cmd.data[6];
            const auto it = docpByOrf.find(orf);
            if (it == docpByOrf.end())
                return APDUResponse{{}, 0x6A, 0x88};
            return APDUResponse{it->second, 0x90, 0x00};
        }

        return std::nullopt;
    }
};

bool isEmptyVerifyProbe(const APDUCommand& cmd)
{
    return cmd.ins == 0x20 && cmd.data.empty();
}

bool isRealVerify(const APDUCommand& cmd)
{
    return cmd.ins == 0x20 && !cmd.data.empty();
}

bool isChangeReferenceDataCmd(const APDUCommand& cmd)
{
    return cmd.ins == 0x24; // ISO CHANGE REFERENCE DATA
}

bool isActivateCmd(const APDUCommand& cmd)
{
    return cmd.ins == 0x44; // ISO ACTIVATE
}

// Neither RESET RETRY COUNTER nor any VERIFY (with or without data) reached
// the card from @p mark on: nothing an unblock could spend a try with.
bool noUnblockCommandSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    return std::none_of(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(),
                        [](const APDUCommand& cmd) { return cmd.ins == 0x2C || cmd.ins == 0x20; });
}

// SELECT BY FID for the AODF (0x4408, per odfPointingAtAodf()) —
// reaching the wire proves a call actually engaged card.readProfile(): the
// plugin's override ran and looked the card up, where the base
// CardPlugin::activateSigningKey default touches the session/channel not at
// all and could never produce this SELECT.
bool isSelectAodfFid(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data.size() == 2 && cmd.data[0] == 0x44 && cmd.data[1] == 0x08;
}

bool logHasProbeFor(const std::vector<APDUCommand>& log, std::uint8_t ref)
{
    return std::any_of(log.begin(), log.end(),
                       [ref](const APDUCommand& c) { return isEmptyVerifyProbe(c) && c.p2 == ref; });
}

// Kind-lookup helper. On a AppletSuiteGen1 (usesPace) card the CAN classifies as
// PinKind::Can on any interface, so Can is unique per AppletSuiteGen1 entry set.
// Callers needing a specific object by label should use findByLabel. On a
// miss, records a non-fatal failure and returns a default-constructed
// sentinel entry rather than dereferencing end().
const LibreSCRS::Plugin::PinStatusEntry& findByKind(const std::vector<LibreSCRS::Plugin::PinStatusEntry>& entries,
                                                    PinKind kind)
{
    static const LibreSCRS::Plugin::PinStatusEntry sentinel{};
    const auto it = std::find_if(entries.begin(), entries.end(), [kind](const auto& e) { return e.kind == kind; });
    EXPECT_NE(it, entries.end()) << "no entry with the requested PinKind";
    return it == entries.end() ? sentinel : *it;
}

const LibreSCRS::Plugin::PinStatusEntry& findByLabel(const std::vector<LibreSCRS::Plugin::PinStatusEntry>& entries,
                                                     std::string_view label)
{
    static const LibreSCRS::Plugin::PinStatusEntry sentinel{};
    const auto it = std::find_if(entries.begin(), entries.end(), [label](const auto& e) { return e.label == label; });
    EXPECT_NE(it, entries.end()) << "no entry with the requested label";
    return it == entries.end() ? sentinel : *it;
}

// The id the plugin publishes for the PIN it lists under @p label: what a PIN
// operation names that PIN by.
PinId listedPinId(const CardPlugin& plugin, CardSession& session, std::string_view label)
{
    return findByLabel(plugin.getPINList(session), label).id;
}

// An identity no key of any scripted card has.
KeyId noSuchKey()
{
    KeyId id;
    id.bytes.fill(0xEE);
    return id;
}

// ---------------------------------------------------------------------------
// Fixture files.
// ---------------------------------------------------------------------------

// EF.TokenInfo carrying BOTH optional identification fields, in PKCS#15
// order: SEQUENCE { INTEGER 0, OCTET STRING serial,
// UTF8String manufacturerID, [0] IMPLICIT label }. Needed because the
// plugin's family markers are matched per FIELD — a fixture that can only
// set the label cannot tell the two dimensions apart.
// Callers keep both strings short: the single-byte DER length form below
// caps the SEQUENCE at 127 content bytes.
std::vector<std::uint8_t> tokenInfoWithManufacturerAndLabel(const std::string& manufacturer, const std::string& label)
{
    std::vector<std::uint8_t> inner = {0x02, 0x01, 0x00, 0x04, 0x02, 0x30, 0x31};
    inner.push_back(0x0C); // UTF8String manufacturerID
    inner.push_back(static_cast<std::uint8_t>(manufacturer.size()));
    inner.insert(inner.end(), manufacturer.begin(), manufacturer.end());
    inner.push_back(0x80); // [0] IMPLICIT label
    inner.push_back(static_cast<std::uint8_t>(label.size()));
    inner.insert(inner.end(), label.begin(), label.end());
    EXPECT_LE(inner.size(), 127u) << "fixture exceeds the single-byte DER length form";
    std::vector<std::uint8_t> out = {0x30, static_cast<std::uint8_t>(inner.size())};
    out.insert(out.end(), inner.begin(), inner.end());
    return out;
}

// The hardware-captured EF.TokenInfo manufacturerID that resolves the
// issuer-tool key-activation family (contact capture 2026-05-10). Kept as
// one constant so the "matched" and "must not match" fixtures below cannot
// drift apart.
constexpr std::string_view kIssuerToolManufacturerId = "A.E.T. Europe B.V.";

// Stand-in for that card's EF.TokenInfo label. On the real card the label
// is the cardholder's name followed by a national identifier; it is
// replaced here by an obviously synthetic string, and the point of the
// tests below is that NO code path ever looks at this field for family
// resolution.
constexpr std::string_view kSyntheticHolderLabel = "Synthetic Holder 000000000";

// Synthetic AODF: one fixed service PIN ("SVC", ref 0x03) marked BOTH
// change-disabled and unblock-disabled — the flag shape a CAN also has,
// but on a plain card with no PACE evidence.
std::vector<std::uint8_t> serviceDisabledPinAodf()
{
    return {0x30, 0x29,                               // SEQUENCE (41)
            0x30, 0x05, 0x0C, 0x03, 0x53, 0x56, 0x43, //   CommonObjectAttributes "SVC"
            0x30, 0x03, 0x04, 0x01, 0x03,             //   CommonAuthObjectAttributes: id 03
            0xA1, 0x1B, 0x30, 0x19,                   //   [1] { PinAttributes
            0x03, 0x02, 0x00, 0x38,                   //     pinFlags: change-disabled,
                                                      //     unblock-disabled, initialized
            0x0A, 0x01, 0x01,                         //     pinType ascii
            0x02, 0x01, 0x04,                         //     minLength 4
            0x02, 0x01, 0x04,                         //     storedLength 4
            0x02, 0x01, 0x08,                         //     maxLength 8
            0x80, 0x01, 0x03,                         //     pinReference 0x03
            0x30, 0x04, 0x04, 0x02, 0x3F, 0x00};      //     path 3F00 }
}

// Synthetic AODF: the plain "PIN" (ref 0x01) followed by a second auth
// object whose CommonObjectAttributes carries NO label (ref 0x05).
std::vector<std::uint8_t> emptyLabelSecondPinAodf()
{
    auto out = plainPinAodf();
    const std::vector<std::uint8_t> second = {0x30, 0x24, // SEQUENCE (36)
                                              0x30, 0x00, //   CommonObjectAttributes: empty (no label)
                                              0x30, 0x03, 0x04, 0x01, 0x05, //   CommonAuthObjectAttributes: id 05
                                              0xA1, 0x1B, 0x30, 0x19,       //   [1] { PinAttributes
                                              0x03, 0x02, 0x00, 0x08,       //     pinFlags 0x08 (initialized)
                                              0x0A, 0x01, 0x01,             //     pinType ascii
                                              0x02, 0x01, 0x04,             //     minLength 4
                                              0x02, 0x01, 0x04,             //     storedLength 4
                                              0x02, 0x01, 0x08,             //     maxLength 8
                                              0x80, 0x01, 0x05,             //     pinReference 0x05
                                              0x30, 0x04, 0x04, 0x02, 0x3F, 0x00}; //     path 3F00 }
    out.insert(out.end(), second.begin(), second.end());
    return out;
}

// Synthetic AODF: ONE SIGN PIN ("Sign PIN", ref 0x92) local + in the
// signature DF (path 3F00/0DF5, matching kAppletSuiteGen1SignatureDf), with
// pinFlags 0x40 (local bit set, initialized bit CLEAR) — a transport-state
// credential, unlike the hardware-captured AppletSuiteGen1 fixture's
// Signature PIN (pinFlags 0x48: local + initialized, i.e. already
// personalized). Paired with the "SSCDv1 PACE MD" token label this
// resolves FamilyId::AppletSuiteGen1 (supportsTransportPin=true), so
// derivePinStatus classifies kind=SignPin, state=Transport,
// activatable=true — the plugin-level activateTransportPin "success" path.
std::vector<std::uint8_t> transportSignPinAodf()
{
    return {0x30, 0x30,                                      // SEQUENCE (48)
            0x30, 0x0A, 0x0C, 0x08, 0x53, 0x69, 0x67, 0x6E,  //   CommonObjectAttributes
            0x20, 0x50, 0x49, 0x4E,                          //     UTF8String "Sign PIN"
            0x30, 0x03, 0x04, 0x01, 0x92,                    //   CommonAuthObjectAttributes: id 92
            0xA1, 0x1D, 0x30, 0x1B,                          //   [1] { PinAttributes
            0x03, 0x02, 0x00, 0x40,                          //     pinFlags 0x40 (local, NOT initialized)
            0x0A, 0x01, 0x01,                                //     pinType ascii
            0x02, 0x01, 0x04,                                //     minLength 4
            0x02, 0x01, 0x04,                                //     storedLength 4
            0x02, 0x01, 0x08,                                //     maxLength 8
            0x80, 0x01, 0x92,                                //     pinReference 0x92
            0x30, 0x06, 0x04, 0x04, 0x3F, 0x00, 0x0D, 0xF5}; //     path 3F00/0DF5 }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

struct FakeCardRig
{
    std::shared_ptr<CardSession> session;
    std::shared_ptr<LifecycleCard> card;
};

FakeCardRig makeRig(const char* readerName, std::map<std::uint16_t, std::vector<std::uint8_t>> files,
                    std::map<std::uint8_t, int> probeTries)
{
    FakeCardRig rig;
    rig.session = makeDetachedCardSession(readerName);
    rig.card = std::make_shared<LifecycleCard>();
    rig.card->files = std::move(files);
    rig.card->probeTries = std::move(probeTries);

    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter([card = rig.card](const APDUCommand& cmd) { return (*card)(cmd); });

    // Pre-install a PlainChannel bound to the PKCS#15 AID so the plugin's
    // activateChannelFor takes the injected-channel fast path (the
    // detached session cannot run a real SELECT-based activation).
    ChannelInjector::installForTesting(*rig.session, std::make_unique<PlainChannel>(conn, pkcs15Aid()));
    return rig;
}

// AppletSuiteGen1 scripted card: hardware-scanned AODF (kAppletSuiteGen1Aodf20260718) behind
// the hardware-captured EF.TokenInfo label "SSCDv1 PACE MD" (contact scan
// 2026-07-20, production readProfile path) — resolveFamilyId classifies it
// FamilyId::AppletSuiteGen1, opening the probe gate (probeSafe family
// row), so the probe script (User PIN 3, Signature PIN 3, PUK 5) supplies
// the counters. The CAN reference is deliberately absent from the script (a
// non-VERIFY-able object — the real card answers 6A88).
FakeCardRig makeAppletSuiteGen1Rig(const char* readerName)
{
    const auto& aodf = LibreSCRS::test::fixtures::kAppletSuiteGen1Aodf20260718;
    return makeRig(readerName,
                   {{0x5031, odfPointingAtAodf()},
                    {0x5032, tokenInfoWithLabel("SSCDv1 PACE MD")},
                    {0x4408, {aodf.begin(), aodf.end()}}},
                   {{0x86, 3}, {0x92, 3}, {0x93, 5}});
}

// Same AppletSuiteGen1 rig, PLUS a scripted DOCP answer for the PUK (ORF 0x13, ref
// 0x93 & 0x1F) and the User PIN (ORF 0x06, ref 0x86 & 0x1F): readCounters
// now resolves retriesLeft (and, for the PUK, uses/unblocks) from the DOCP
// itself, so the empty-VERIFY fallback probe never reaches those two
// references. The Signature PIN (ORF 0x12) and CAN (ORF 0x02) have no
// DOCP entry and keep going through the empty-VERIFY probe, same as the
// plain AppletSuiteGen1 rig. Kept separate from makeAppletSuiteGen1Rig so the other
// AppletSuiteGen1 tests (which assert the empty-VERIFY probe reaches 0x86/0x93)
// are unaffected.
FakeCardRig makeAppletSuiteGen1RigWithDocp(const char* readerName)
{
    auto rig = makeAppletSuiteGen1Rig(readerName);
    const auto& pukDocp = LibreSCRS::test::fixtures::kAppletSuiteGen1PukDocp;
    const auto& userPinDocp = LibreSCRS::test::fixtures::kAppletSuiteGen1UserPinDocp;
    rig.card->docpByOrf = {{0x13, {pukDocp.begin(), pukDocp.end()}}, {0x06, {userPinDocp.begin(), userPinDocp.end()}}};
    return rig;
}

// Unseen generic PKCS#15 card: one plain PIN, no family row. The probe
// script would answer tries=3 — the gate must prevent it from ever being
// asked.
FakeCardRig makeUnknownRig(const char* readerName)
{
    return makeRig(readerName,
                   {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel("PKI Token")}, {0x4408, plainPinAodf()}},
                   {{0x01, 3}});
}

// AppletSuiteGen1 card with a single transport-state Signature PIN
// (transportSignPinAodf): same hardware-captured token label as
// makeAppletSuiteGen1Rig (resolves FamilyId::AppletSuiteGen1,
// supportsTransportPin=true), but the AODF itself is synthetic — a
// not-yet-initialized SIGN PIN, unlike the real hardware capture's
// already-personalized one. Used only by activateTransportPin's success
// tests; no probe script needed (activation never reads counters).
FakeCardRig makeAppletSuiteGen1TransportSignRig(const char* readerName)
{
    return makeRig(readerName,
                   {{0x5031, odfPointingAtAodf()},
                    {0x5032, tokenInfoWithLabel("SSCDv1 PACE MD")},
                    {0x4408, transportSignPinAodf()}},
                   {});
}

// Issuer-tool key-activation family rig: one plain PIN behind an
// EF.TokenInfo whose manufacturerID is the hardware capture and whose
// label is a synthetic holder string. The probe script WOULD answer
// tries=3 — that row's probeSafe is false, so nothing may ask.
FakeCardRig makeIssuerToolFamilyRig(const char* readerName)
{
    return makeRig(readerName,
                   {{0x5031, odfPointingAtAodf()},
                    {0x5032, tokenInfoWithManufacturerAndLabel(std::string(kIssuerToolManufacturerId),
                                                               std::string(kSyntheticHolderLabel))},
                    {0x4408, plainPinAodf()}},
                   {{0x01, 3}});
}

// @p files with one EC key added (object id 01, reference 0x47) and the
// certificate @p certDer over it: the ODF names a private key directory and a
// certificate directory beside the AODF. The key is protected by the PIN whose
// object id is @p authId; empty, it names none.
std::map<std::uint16_t, std::vector<std::uint8_t>> withOneKey(std::map<std::uint16_t, std::vector<std::uint8_t>> files,
                                                              const std::vector<std::uint8_t>& certDer,
                                                              const std::vector<std::uint8_t>& authId = {0x01})
{
    files[0x5031] = joined({{0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x01},
                            {0xA4, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x04},
                            odfPointingAtAodf()});
    files[0x4401] = ecPrivateKeyRecordFor(0x01, 0x47, authId, 0x5015, false);
    files[0x4404] = certificateRecord(0x01, 0x4410);
    files[0x4410] = certDer;
    return files;
}

// The plain PIN behind @p tokenInfo, as a file set.
std::map<std::uint16_t, std::vector<std::uint8_t>> plainPinCard(std::vector<std::uint8_t> tokenInfo)
{
    return {{0x5031, odfPointingAtAodf()}, {0x5032, std::move(tokenInfo)}, {0x4408, plainPinAodf()}};
}

std::shared_ptr<CardPlugin> loadPkcs15Plugin(CardPluginService& registry)
{
    for (const auto& p : registry.plugins()) {
        if (p->pluginId() == "pkcs15")
            return p;
    }
    return nullptr;
}

} // namespace

// ---------------------------------------------------------------------------
// AppletSuiteGen1 AODF + the hardware-captured token label → the plugin resolves
// FamilyId::AppletSuiteGen1 and entries combine card-asserted evidence
// (PUK via soPin + the unblock chain, Signature PIN via the family
// signature-DF marker) with the AppletSuiteGen1 family row: change advertised for
// User/Signature PIN, retriesMax from the row, counters from the
// (probe-safe) empty-VERIFY probe. Unblock stays un-advertised — the
// RESET RETRY COUNTER variant is not hardware-verified for this family.
// This rig models a PLAIN (contact) session, so the CAN record classifies
// conservatively (kind=Can requires session PACE evidence; the PACE-gated
// half of that rule is covered at the derivation level — a scripted plain
// card cannot complete a real PACE handshake).
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, AppletSuiteGen1AodfProducesClassifiedEntries)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Lifecycle AppletSuiteGen1 Reader 0");
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 4u);

    // AODF order is preserved: CAN, User PIN, PUK, Signature PIN.
    const auto& can = entries[0];
    const auto& user = entries[1];
    const auto& puk = entries[2];
    const auto& sign = entries[3];

    // CAN record on a PLAIN session: recognised as Can via the family's
    // card-level PACE signal (usesPace) corroborated by the AODF's
    // change-disabled + unblock-disabled shape. The flags ALONE never
    // overclaim — a non-PACE family keeps a disabled service PIN as a PIN.
    // The CAN has no VERIFY-able reference, so its counter stays absent.
    EXPECT_EQ(can.label, "PACE CAN");
    EXPECT_EQ(can.id.reference, 0x02);
    EXPECT_EQ(can.kind, PinKind::Can);
    EXPECT_FALSE(can.canChange); // change-disabled AODF veto + Can is never changeable
    EXPECT_FALSE(can.unblockable);
    EXPECT_EQ(can.retriesLeft, std::nullopt); // not a VERIFY-able reference
    EXPECT_EQ(can.retriesMax, std::nullopt);  // Can borrows no retry ceiling from the user row
    EXPECT_NE(can.state, PinState::Blocked);

    // User PIN: global user credential; the AppletSuiteGen1 row advertises change
    // and retriesMax=3, the open probe gate supplies retriesLeft. Unblock is
    // NOT advertised (RRC variant not hardware-verified) even though the
    // AODF chains it to the PUK.
    EXPECT_EQ(user.label, "User PIN");
    EXPECT_EQ(user.id.reference, 0x86);
    EXPECT_EQ(user.kind, PinKind::UserPin);
    EXPECT_EQ(user.state, PinState::Operational);
    EXPECT_TRUE(user.canChange);
    EXPECT_FALSE(user.unblockable);
    EXPECT_EQ(user.retriesLeft, std::optional<int>{3});
    EXPECT_EQ(user.retriesMax, std::optional<int>{3});
    EXPECT_NE(user.state, PinState::Blocked);

    // Global PUK: soPin + unblock-disabled unblocking authority — a PUK,
    // NOT a user PIN; never changeable, never itself unblockable. The kind
    // is evidence-driven (soPin + unblock chain); the row supplies
    // retriesMax=5 and the probe answers 5.
    //
    // This rig has NO scripted DOCP (makeAppletSuiteGen1Rig, not *WithDocp): GET
    // DATA (ODD) answers 6A88, so readCounters comes back all-absent and
    // retriesLeft/retriesMax fall all the way back to the empty-VERIFY
    // probe (5) and the AppletSuiteGen1 quirk row (5) respectively — the graceful-
    // degradation path. usesLeft/usesMax/unblocksLeft have no fallback
    // source at all (derivePinStatus never sets them; only the post-
    // derivation DOCP merge in getPINList does) and MUST stay absent —
    // the regression guard against a DOCP-less card spuriously reporting
    // usage/unblock counters it never asserted.
    EXPECT_EQ(puk.label, "Global PUK");
    EXPECT_EQ(puk.id.reference, 0x93);
    EXPECT_EQ(puk.kind, PinKind::Puk);
    EXPECT_EQ(puk.state, PinState::Operational);
    EXPECT_FALSE(puk.canChange);
    EXPECT_FALSE(puk.unblockable);
    EXPECT_EQ(puk.retriesLeft, std::optional<int>{5}); // VERIFY fallback
    EXPECT_EQ(puk.retriesMax, std::optional<int>{5});  // quirk fallback
    EXPECT_FALSE(puk.usesLeft.has_value());
    EXPECT_FALSE(puk.usesMax.has_value());
    EXPECT_FALSE(puk.unblocksLeft.has_value());

    // Signature PIN: the resolved family activates the signature-DF marker
    // (path 3F00 0DF5), separating it from a user PIN; the row advertises
    // change and retriesMax=3.
    EXPECT_EQ(sign.label, "Signature PIN");
    EXPECT_EQ(sign.id.reference, 0x92);
    EXPECT_EQ(sign.kind, PinKind::SignPin);
    EXPECT_EQ(sign.state, PinState::Operational);
    EXPECT_TRUE(sign.canChange);
    EXPECT_EQ(sign.retriesLeft, std::optional<int>{3});
    EXPECT_EQ(sign.retriesMax, std::optional<int>{3});

    // Non-consumption: the empty-VERIFY status probe DOES reach the wire
    // (probe-safe family), but no real VERIFY ever leaves getPINList.
    EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x86));
    EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x92));
    EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x93));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

// ---------------------------------------------------------------------------
// A change-disabled + unblock-disabled auth object on a card whose family is
// Unknown (token label resolves to no quirk row) must NOT be promoted to Can —
// the flags shape alone never overclaims. This is the "fixed service PIN on a
// non-PACE card stays a PIN" guard the usesPace/paceGated OR-form must honour.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, DisabledServicePinOnNonPaceCardStaysUserPin)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // "PKI Token" resolves to FamilyId::Unknown (no quirk row -> usesPace
    // unavailable); the plain session means paceGated is false too.
    auto rig = makeRig(
        "Pkcs15 Lifecycle NonPace Reader 0",
        {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel("PKI Token")}, {0x4408, serviceDisabledPinAodf()}},
        {{0x03, 3}});
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].id.reference, 0x03);
    EXPECT_EQ(entries[0].kind, PinKind::UserPin); // NOT Can
    EXPECT_FALSE(entries[0].canChange);           // change-disabled veto
}

// ---------------------------------------------------------------------------
// Unseen PKCS#15 card → conservative entries: evidence-only kind, no
// counters, no probe, nothing advertised.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, UnknownCardEntriesStayConservative)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeUnknownRig("Pkcs15 Lifecycle Unknown Reader 0");
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 1u);

    const auto& pin = entries[0];
    EXPECT_EQ(pin.label, "PIN");
    EXPECT_EQ(pin.id.reference, 0x01);
    // Plain initialized PIN with a non-zero reference and no auxiliary
    // flags classifies as a user PIN on card-asserted evidence alone.
    EXPECT_EQ(pin.kind, PinKind::UserPin);
    EXPECT_EQ(pin.state, PinState::Operational);
    EXPECT_FALSE(pin.probeSafe);
    EXPECT_EQ(pin.retriesLeft, std::nullopt);
    EXPECT_EQ(pin.retriesMax, std::nullopt);
    EXPECT_FALSE(pin.unblockable);
    EXPECT_NE(pin.state, PinState::Blocked);
    // Quirkless families keep the evidence-only change advertisement
    // (non-PUK, non-SO, no change-disabled veto) — the shape this plugin
    // shipped before the derivation engine.
    EXPECT_TRUE(pin.canChange);

    // No family row → the retry-counter probe must never have been sent.
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isEmptyVerifyProbe));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

// ---------------------------------------------------------------------------
// The tries-left probe is gated on family probe-safety: a card without a
// resolved family (probeSafe unavailable) sends NO empty-VERIFY APDU and
// retriesLeft stays unset, no matter how willing the card's script is. The
// gate-OPEN half runs against the AppletSuiteGen1 rig, whose captured label resolves
// a probe-safe family row: the counters flow through, and an arbitrary
// unrecognized label on the SAME card shape must still keep the gate shut
// (guards against a regression that re-introduces an unverified matcher).
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, TriesLeftProbeGatedByProbeSafe)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    {
        // Generic card, no family row: the scripted card WOULD answer the
        // probe with 63 C3, but the gate must keep the probe off the wire.
        auto rig = makeUnknownRig("Pkcs15 Lifecycle Gate Reader 0");
        const auto entries = plugin->getPINList(*rig.session);
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_EQ(entries[0].retriesLeft, std::nullopt);
        EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isEmptyVerifyProbe));
    }
    {
        // AppletSuiteGen1 card, captured label → probe-safe family row → gate OPEN:
        // per-reference probes leave getPINList and the counters land.
        auto rig = makeAppletSuiteGen1Rig("Pkcs15 Lifecycle Gate Reader 1");
        const auto entries = plugin->getPINList(*rig.session);
        ASSERT_EQ(entries.size(), 4u);
        EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x86));
        EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x92));
        EXPECT_TRUE(logHasProbeFor(rig.card->log, 0x93));
        EXPECT_EQ(entries[1].retriesLeft, std::optional<int>{3});
        EXPECT_EQ(entries[2].retriesLeft, std::optional<int>{5});
        EXPECT_EQ(entries[3].retriesLeft, std::optional<int>{3});
        EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
    }
}

// ---------------------------------------------------------------------------
// The issuer-tool key-activation family resolves from the hardware-captured
// EF.TokenInfo manufacturerID. Family resolution is observable through
// readKeys as the row's key-activation guidance reaching every key a PIN
// protects: a card with no family row leaves that field absent, so the
// guidance IS the marker's effect.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, IssuerToolFamilyResolvesFromCapturedManufacturerId)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = makeEcTestKey("P-256");

    auto rig = makeRig("Pkcs15 Lifecycle ManufacturerMarker Reader 0",
                       withOneKey(plainPinCard(tokenInfoWithManufacturerAndLabel(std::string(kIssuerToolManufacturerId),
                                                                                 std::string(kSyntheticHolderLabel))),
                                  key.certDer),
                       {{0x01, 3}});
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 1u);

    const auto& pin = entries[0];
    EXPECT_EQ(pin.label, "PIN");
    EXPECT_EQ(pin.id.reference, 0x01);
    EXPECT_EQ(pin.kind, PinKind::UserPin);

    // The family row's display-only guidance: present exactly because the
    // manufacturerID marker matched.
    const auto keys = plugin->readKeys(*rig.session);
    ASSERT_EQ(keys.size(), 1u);
    ASSERT_EQ(pin.protects.size(), 1u);
    EXPECT_EQ(pin.protects[0], keys[0].id);
    EXPECT_TRUE(keys[0].activationGuidance.has_value());
    // Resolution alone must not assert a pending activation — that needs key
    // or certificate state evidence no plugin reads yet.
    EXPECT_FALSE(keys[0].activationPending);
    EXPECT_FALSE(keys[0].activatable);

    // Control: the SAME card behind a generic manufacturerID stays
    // quirkless, so the guidance is attributable to the marker and not to
    // the card shape.
    auto control = makeRig(
        "Pkcs15 Lifecycle ManufacturerMarker Reader 1",
        withOneKey(plainPinCard(tokenInfoWithManufacturerAndLabel("Generic Vendor", "Generic Token")), key.certDer),
        {{0x01, 3}});
    const auto controlKeys = plugin->readKeys(*control.session);
    ASSERT_EQ(controlKeys.size(), 1u);
    EXPECT_FALSE(controlKeys[0].activationGuidance.has_value());
}

// The guidance concerns a key the holder unlocks with a PIN: a key of the
// same family whose record names no PIN is described, offered for nothing,
// and carries no guidance.
TEST(Pkcs15PinLifecycle, IssuerToolFamilyKeyThatNamesNoPinCarriesNoGuidance)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = makeEcTestKey("P-256");

    auto rig = makeRig("Pkcs15 Lifecycle ManufacturerMarker Reader 2",
                       withOneKey(plainPinCard(tokenInfoWithManufacturerAndLabel(std::string(kIssuerToolManufacturerId),
                                                                                 std::string(kSyntheticHolderLabel))),
                                  key.certDer, {}),
                       {{0x01, 3}});
    const auto keys = plugin->readKeys(*rig.session);
    ASSERT_EQ(keys.size(), 1u);
    EXPECT_EQ(keys[0].protection, LibreSCRS::Plugin::KeyProtection::Unknown);
    EXPECT_FALSE(keys[0].activationGuidance.has_value());
}

// ---------------------------------------------------------------------------
// Field discipline: every family marker is matched against ONE declared
// EF.TokenInfo field and never against the others. The load-bearing case is
// the label — on a personalised card it holds the cardholder's name and a
// national identifier, so it must never become a match key for this family.
// Both directions are asserted: the manufacturerID marker text placed in the
// label must not resolve, and the label-dimension marker text placed in the
// manufacturerID must not resolve either (a "search every field" regression
// would pass one direction and fail the other).
//
// The second block is the sharper of the two: the label-dimension family is
// probe-safe, so a cross-over match would also open the counter-probe gate —
// the empty-VERIFY assertion catches it on the wire, not just in a field.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, HolderLabelIsNeverUsedAsAFamilyMarker)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    {
        // manufacturerID marker text sitting in the LABEL: no resolution,
        // so the card's key carries none of that family's guidance.
        const auto key = makeEcTestKey("P-256");
        auto rig = makeRig("Pkcs15 Lifecycle MarkerField Reader 0",
                           withOneKey(plainPinCard(tokenInfoWithManufacturerAndLabel(
                                          "Generic Vendor", std::string(kIssuerToolManufacturerId))),
                                      key.certDer),
                           {{0x01, 3}});
        const auto keys = plugin->readKeys(*rig.session);
        ASSERT_EQ(keys.size(), 1u);
        EXPECT_FALSE(keys[0].activationGuidance.has_value());
        const auto entries = plugin->getPINList(*rig.session);
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_FALSE(entries[0].probeSafe);
        EXPECT_EQ(entries[0].retriesLeft, std::nullopt);
        EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isEmptyVerifyProbe));
    }
    {
        // Label-dimension marker text sitting in the manufacturerID: no
        // resolution, and — since that family is probe-safe — no probe.
        auto rig = makeRig("Pkcs15 Lifecycle MarkerField Reader 1",
                           {{0x5031, odfPointingAtAodf()},
                            {0x5032, tokenInfoWithManufacturerAndLabel("SSCDv1 PACE MD", "Generic Token")},
                            {0x4408, plainPinAodf()}},
                           {{0x01, 3}});
        const auto entries = plugin->getPINList(*rig.session);
        ASSERT_EQ(entries.size(), 1u);
        EXPECT_FALSE(entries[0].probeSafe);
        EXPECT_EQ(entries[0].retriesLeft, std::nullopt);
        EXPECT_EQ(entries[0].retriesMax, std::nullopt);
        EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isEmptyVerifyProbe));
    }
}

// ---------------------------------------------------------------------------
// The invariant that lets the marker ship on its own: resolving the
// issuer-tool family opens NO counter probe. Its row's probeSafe stays false
// until a retry-counter query is measured non-consuming on that card, so
// getPINList must leave the counters absent and put no INS 0x20 of any form
// on the wire — the scripted card's willingness to answer notwithstanding.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, IssuerToolFamilyCountersStayAbsentAndUnprobed)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeIssuerToolFamilyRig("Pkcs15 Lifecycle IssuerToolProbe Reader 0");
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 1u);

    EXPECT_FALSE(entries[0].probeSafe);
    EXPECT_EQ(entries[0].retriesLeft, std::nullopt);
    EXPECT_EQ(entries[0].retriesMax, std::nullopt);
    EXPECT_NE(entries[0].state, PinState::Blocked);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isEmptyVerifyProbe));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

// ---------------------------------------------------------------------------
// A fixed service PIN (change-disabled + unblock-disabled) on a card with
// NO session PACE evidence keeps its PIN classification: the disabled
// flags are only CORROBORATION for the Can kind, never sufficient alone.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, DisabledFlagsAloneDoNotMakeACan)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeRig(
        "Pkcs15 Lifecycle ServicePin Reader 0",
        {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel("PKI Token")}, {0x4408, serviceDisabledPinAodf()}},
        {});
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 1u);

    const auto& svc = entries[0];
    EXPECT_EQ(svc.label, "SVC");
    EXPECT_EQ(svc.id.reference, 0x03);
    EXPECT_EQ(svc.kind, PinKind::UserPin);
    EXPECT_FALSE(svc.canChange); // change-disabled AODF veto
    EXPECT_FALSE(svc.unblockable);
}

// ---------------------------------------------------------------------------
// A label is the card's, byte for byte: a record without one is listed with
// an empty label, never with a name made up from its reference. Two unlabeled
// records are told apart by their id, which is what a PIN operation names.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, EmptyAodfLabelIsListedAsTheCardCarriesIt)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeRig(
        "Pkcs15 Lifecycle EmptyLabel Reader 0",
        {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel("PKI Token")}, {0x4408, emptyLabelSecondPinAodf()}},
        {});
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 2u);

    EXPECT_EQ(entries[0].label, "PIN");
    EXPECT_EQ(entries[0].id.reference, 0x01);
    EXPECT_EQ(entries[1].label, "");
    EXPECT_EQ(entries[1].id.reference, 0x05);
    EXPECT_NE(entries[0].id, entries[1].id);
}

// ---------------------------------------------------------------------------
// The PUK's full DOCP (uses + unblocks + usesMax, on top of retries) reaches
// getPINList via PKCS15Card::readCounters, and the fallback path (no DOCP
// script entry for a reference) leaves the User PIN's uses/unblocks absent
// — only retriesLeft/retriesMax are ever populated for it (via the
// empty-VERIFY probe / the AppletSuiteGen1 family row), same as before this DOCP
// script existed.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, PukSurfacesUsageAndUnblockCounters)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1RigWithDocp("Pkcs15 Lifecycle Counters Reader 0");
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 4u);

    const auto& puk = findByKind(entries, PinKind::Puk);
    EXPECT_EQ(puk.retriesLeft, std::optional<int>{5});
    EXPECT_EQ(puk.retriesMax, std::optional<int>{5});
    EXPECT_EQ(puk.usesLeft, std::optional<int>{16});
    EXPECT_EQ(puk.usesMax, std::optional<int>{20});
    EXPECT_EQ(puk.unblocksLeft, std::optional<int>{5});

    const auto& user = findByLabel(entries, "User PIN");
    EXPECT_FALSE(user.usesLeft.has_value());
    EXPECT_FALSE(user.unblocksLeft.has_value());
}

// ---------------------------------------------------------------------------
// pkcs15::PKCS15Card::resetRetryCounter (ISO RESET RETRY
// COUNTER), tested
// directly against a minimal scripted connection (same technique as
// LibreSCRS_AetAttestationTests: FakePCSCConnection + a real PlainChannel,
// production selectApplet()/transmit path unmodified) — independent of
// family/quirk resolution, which the plugin-level tests further below cover.
//
// Anti-tautology: the double enforces its OWN, independently chosen "correct"
// P1 for each style (0x01 = ResetOnly, 0x00 = SetsNewPin — the ISO 7816-4
// §7.5.10 conventions the family quirk table's applyIsoExecutionDefaults
// encodes) and rejects anything else with 6A86, exactly like a real card
// refusing an unrecognised P1/P2 combination — so a passing test proves the
// caller-supplied P1 actually reached the wire, not merely that the
// production code and the test read the same constant. The PIN reference
// asserted on the wire is the data-driven value from the PinInfo the test
// builds, never a family default.
// ---------------------------------------------------------------------------

namespace {

pkcs15::PinInfo makeUnblockTargetPinInfo(std::uint8_t pinRef)
{
    pkcs15::PinInfo pin;
    pin.label = "User PIN";
    pin.pinReference = pinRef;
    pin.initialized = true;
    return pin; // path left empty: selectByPath is a no-op, matching these
                // isolated tests' scope (the DF-selection dance is already
                // covered by the shared selectApplet()/selectByPath() paths
                // changePIN/verifyPIN exercise elsewhere).
}

std::vector<std::uint8_t> asBytes(std::string_view s)
{
    return {s.begin(), s.end()};
}

} // namespace

// The status form of VERIFY answered 6983 is a blocked PIN: no tries left,
// not "unknown". getPINList reports this count for a probe-safe family.
TEST(Pkcs15TriesLeft, BlockedStatusAnswerIsZeroTriesLeft)
{
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) // SELECT AID
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x20 && cmd.data.empty()) // VERIFY, status form
            return {{}, 0x69, 0x83};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    EXPECT_EQ(card.getPINTriesLeft(makeUnblockTargetPinInfo(0x01)), 0);
}

TEST(Pkcs15ResetRetryCounter, ResetOnlyStyleSendsPukOnlyAtTheGivenP1)
{
    constexpr std::uint8_t kResetOnlyP1 = 0x01;
    constexpr std::uint8_t kDataDrivenPinRef = 0x86; // NOT a family default — this object's own reference.

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) // SELECT AID
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C) { // RESET RETRY COUNTER
            if (cmd.p1 != kResetOnlyP1)
                return {{}, 0x6A, 0x86};
            return {{}, 0x90, 0x00};
        }
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(kDataDrivenPinRef);

    auto result = card.resetRetryCounter(pinInfo, "12345678", /*newPin=*/"", kResetOnlyP1);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);

    const auto& log = conn.history();
    const auto it = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0x2C; });
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p1, kResetOnlyP1);
    EXPECT_EQ(it->p2, kDataDrivenPinRef); // data-driven pinRef, not a constant
    EXPECT_EQ(it->data, asBytes("12345678"));
}

TEST(Pkcs15ResetRetryCounter, SetsNewPinStyleSendsPukThenNewPin)
{
    constexpr std::uint8_t kSetsNewPinP1 = 0x00;
    constexpr std::uint8_t kDataDrivenPinRef = 0x92;

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C) {
            if (cmd.p1 != kSetsNewPinP1)
                return {{}, 0x6A, 0x86};
            return {{}, 0x90, 0x00};
        }
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(kDataDrivenPinRef);

    auto result = card.resetRetryCounter(pinInfo, "12345678", "4321", kSetsNewPinP1);
    EXPECT_TRUE(result.success);

    const auto& log = conn.history();
    const auto it = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0x2C; });
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p2, kDataDrivenPinRef);
    EXPECT_EQ(it->data, asBytes("123456784321")); // puk || newPin, concatenated raw
}

TEST(Pkcs15ResetRetryCounter, WrongP1IsRejectedAndMapsToGenericFailureNotInvalidPin)
{
    // The double only ever accepts P1==0x01 (ResetOnly); calling with 0x00
    // on purpose proves a form-rejection (6A86) is NOT misread as a wrong-PUK
    // retry count.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C)
            return cmd.p1 == 0x01 ? APDUResponse{{}, 0x90, 0x00} : APDUResponse{{}, 0x6A, 0x86};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x86);

    auto result = card.resetRetryCounter(pinInfo, "12345678", "", /*wrong on purpose=*/0x00);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1); // NOT a retry count — 6A86 is a form/parameter error
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15ResetRetryCounter, WrongPukSwMapsToInvalidPinShapedResultAttributedToPuk)
{
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C)
            return {{}, 0x63, 0xC5}; // wrong PUK, 5 PUK retries left
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x86);

    auto result = card.resetRetryCounter(pinInfo, "wrongpuk", "", 0x01);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, 5);
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15ResetRetryCounter, PukExhaustedSwMapsToBlocked)
{
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C)
            return {{}, 0x69, 0x83};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x86);

    auto result = card.resetRetryCounter(pinInfo, "anything", "", 0x01);
    EXPECT_FALSE(result.success);
    EXPECT_TRUE(result.blocked);
}

TEST(Pkcs15ResetRetryCounter, ReferenceNotFoundSwMapsToGenericFailureNotInvalidPin)
{
    // 6A88 (and by the same code path 6985/6984/6A81/6D00) must never be
    // misread as a wrong-PUK retry signal.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x2C)
            return {{}, 0x6A, 0x88};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x86);

    auto result = card.resetRetryCounter(pinInfo, "anything", "", 0x01);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
}

// ---------------------------------------------------------------------------
// pkcs15::PKCS15Card::changeReferenceData (ISO CHANGE
// REFERENCE DATA, the verb behind pkcs15-plugin's activateTransportPin
// override), tested directly against a minimal scripted connection — same
// technique as the Pkcs15ResetRetryCounter block above, independent of
// family/quirk resolution, which the plugin-level tests further below
// cover.
//
// Anti-tautology: the double enforces its OWN, independently chosen
// "correct" P1 per test (0x00 = one-shot, 0x01 = prior-auth — the ISO
// 7816-4 §7.5.7 conventions the family quirk table's
// applyIsoExecutionDefaults / a future HW-verified row would encode) and
// rejects anything else with 6A86, so a passing test proves the
// caller-supplied P1 actually reached the wire. The PIN reference asserted
// on the wire is the data-driven value from the PinInfo the test builds,
// never a family default.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangeReferenceDataActivation, OneShotFormSendsTransportThenNewAtTheGivenP1)
{
    constexpr std::uint8_t kOneShotP1 = 0x00;
    constexpr std::uint8_t kDataDrivenPinRef = 0x92; // NOT a family default — this object's own reference.

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) // SELECT AID
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24) { // CHANGE REFERENCE DATA
            if (cmd.p1 != kOneShotP1)
                return {{}, 0x6A, 0x86};
            return {{}, 0x90, 0x00};
        }
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(kDataDrivenPinRef);

    auto result = card.changeReferenceData(pinInfo, "transport1", "4321", kOneShotP1);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);

    const auto& log = conn.history();
    const auto it = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0x24; });
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p1, kOneShotP1);
    EXPECT_EQ(it->p2, kDataDrivenPinRef); // data-driven pinRef, not a constant
    EXPECT_EQ(it->data, asBytes("transport14321"));
}

TEST(Pkcs15ChangeReferenceDataActivation, PriorAuthFormSendsNewOnlyAtTheGivenP1)
{
    constexpr std::uint8_t kPriorAuthP1 = 0x01;
    constexpr std::uint8_t kDataDrivenPinRef = 0x92;

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24) {
            if (cmd.p1 != kPriorAuthP1)
                return {{}, 0x6A, 0x86};
            return {{}, 0x90, 0x00};
        }
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(kDataDrivenPinRef);

    // oldValue is empty: the prior-auth form's transport value was already
    // consumed by a separate VERIFY (the plugin-level orchestration below),
    // so this call carries new-only data.
    auto result = card.changeReferenceData(pinInfo, /*oldValue=*/"", "4321", kPriorAuthP1);
    EXPECT_TRUE(result.success);

    const auto& log = conn.history();
    const auto it = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0x24; });
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p2, kDataDrivenPinRef);
    EXPECT_EQ(it->data, asBytes("4321")); // new-only — old block genuinely absent, not padded
}

TEST(Pkcs15ChangeReferenceDataActivation, WrongP1IsRejectedAndMapsToGenericFailureNotInvalidPin)
{
    // The double only ever accepts P1==0x01; calling with 0x00 on purpose
    // proves a form-rejection (6A86) is NOT misread as a wrong-transport-
    // value retry count.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24)
            return cmd.p1 == 0x01 ? APDUResponse{{}, 0x90, 0x00} : APDUResponse{{}, 0x6A, 0x86};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.changeReferenceData(pinInfo, "transport1", "4321", /*wrong on purpose=*/0x00);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1); // NOT a retry count — 6A86 is a form/parameter error
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15ChangeReferenceDataActivation, WrongTransportValueSwMapsToInvalidPinShapedResultAttributedToTransport)
{
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24)
            return {{}, 0x63, 0xC5}; // wrong transport value, 5 retries left
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.changeReferenceData(pinInfo, "wrongtransport", "4321", 0x00);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, 5);
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15ChangeReferenceDataActivation, TransportExhaustedSwMapsToBlocked)
{
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24)
            return {{}, 0x69, 0x83};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.changeReferenceData(pinInfo, "anything", "4321", 0x00);
    EXPECT_FALSE(result.success);
    EXPECT_TRUE(result.blocked);
}

TEST(Pkcs15ChangeReferenceDataActivation, ReferenceNotFoundSwMapsToGenericFailureNotInvalidPin)
{
    // 6A88 (and by the same code path 6985/6984/6A81/6D00) must never be
    // misread as a wrong-transport-value retry signal.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24)
            return {{}, 0x6A, 0x88};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.changeReferenceData(pinInfo, "anything", "4321", 0x00);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
}

// The plugin's activateTransportPin leak guard (P1=0x01 prior-auth form)
// wraps VERIFY-then-CHANGE in a try/catch: an intra-verb transport drop
// between the successful VERIFY and the follow-up CHANGE must trigger a
// best-effort security-state clear rather than leaving a verified secret's
// state dangling on the card. No real family currently sets
// transportChangeP1=0x01 (both AppletSuiteGen1 and AppletSuiteGen2 use the
// ISO-default 0x00 via applyIsoExecutionDefaults — see
// pin_family_quirks.cpp), so that plugin-level orchestration has no
// reachable end-to-end path through the registry funnel today
// (resolveFamilyId / findFamilyQuirks are non-parametric static lookups
// with no production injection seam). This test instead proves the two underlying facts the
// guard depends on, directly at the card-verb layer: (1) an intra-verb
// drop surfaces as a propagating exception — never silently misread as a
// wrong-transport-value SW — so the plugin's catch block has something
// real to catch, and (2) a subsequent applet re-select (the exact
// mechanism performSecStateClear's ReselectApplet variant uses) recovers
// once the transport is back. A companion plugin-funnel leak-guard test
// belongs alongside these once a real HW-verified P1=0x01 family exists.
TEST(Pkcs15ChangeReferenceDataActivation, PriorAuthFormIntraVerbDropAfterVerifyPropagatesAndReselectRecovers)
{
    bool dropSelect = false;

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) { // SELECT AID (either P2 form)
            if (dropSelect)
                return {{}, 0x6A, 0x82}; // applet not found — transport dropped
            return {{}, 0x90, 0x00};
        }
        if (cmd.ins == 0x20 && !cmd.data.empty()) // VERIFY (the transport value)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x24) // CHANGE REFERENCE DATA
            return {{}, 0x90, 0x00};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto verifyResult = card.verifyPIN(pinInfo, "transport1");
    ASSERT_TRUE(verifyResult.success);

    dropSelect = true; // simulate the intra-verb transport drop
    EXPECT_THROW(card.changeReferenceData(pinInfo, "", "4321", 0x01), std::runtime_error);

    dropSelect = false; // transport is back
    EXPECT_TRUE(card.selectApplet());
}

// ---------------------------------------------------------------------------
// pkcs15::PKCS15Card::activate (ISO ACTIVATE, the verb
// behind pkcs15-plugin's activateSigningKey override), tested directly
// against a minimal scripted connection — same technique as the
// Pkcs15ResetRetryCounter / Pkcs15ChangeReferenceDataActivation blocks
// above, independent of family/quirk resolution.
//
// Anti-tautology: the double enforces its OWN, independently chosen
// "correct" P1/P2 (the ISO 7816-9 ACTIVATE convention the family quirk
// table's applyIsoExecutionDefaults encodes: `keyActivate = {0x44, 0x00,
// 0x00}`) and rejects anything else with 6A86, so a passing test proves
// the caller-supplied P1/P2 actually reached the wire.
//
// Coverage note (front-loaded — read before the plugin-funnel section
// further below): KeyData::activatable and KeyData::activationPending keep
// their conservative FALSE default for EVERY family today — there is no
// FamilyQuirks field and no key evidence at all whose value could flip them (unlike rrcVariantKnown, which a
// future hardware campaign COULD flip). So pkcs15-plugin's
// activateSigningKey override has NO reachable success path through the
// real registry funnel for any family, including AppletSuiteGen1 — the
// plugin-funnel tests below only ever observe the Unsupported gate. The
// tests in THIS block instead prove the two facts that override's body
// composes, unbranched, into its result: PKCS15Card::activate's own SW
// mapping (9000 / 6985-idempotent / other-failure) and — reusing
// verifyPIN, already exercised via changePIN elsewhere — the
// VERIFY-side 63Cx-to-retry-shaped-failure mapping
// LibreSCRS::Plugin::classifyPinOutcome then turns into InvalidPin.
// ---------------------------------------------------------------------------

TEST(Pkcs15KeyActivation, OkSwActivatesAtTheGivenP1P2)
{
    constexpr std::uint8_t kP1 = 0x00; // AppletSuiteGen1's keyActivate.p1 (the family table's ISO default).
    constexpr std::uint8_t kP2 = 0x00; // ditto keyActivate.p2 — caller-supplied, never a PKCS15Card constant.
    constexpr std::uint8_t kDataDrivenPinRef = 0x92; // the guarding SIGN PIN's own reference (path navigation only).

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) // SELECT AID
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x44) { // ACTIVATE
            if (cmd.p1 != kP1 || cmd.p2 != kP2)
                return {{}, 0x6A, 0x86};
            return {{}, 0x90, 0x00};
        }
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(kDataDrivenPinRef);

    auto result = card.activate(pinInfo, kP1, kP2);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);

    const auto& log = conn.history();
    const auto it = std::find_if(log.begin(), log.end(), [](const APDUCommand& c) { return c.ins == 0x44; });
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p1, kP1);
    EXPECT_EQ(it->p2, kP2);
}

TEST(Pkcs15KeyActivation, AlreadyActiveSwIsIdempotentSuccess)
{
    // ISO ACTIVATE on an already-operational key answers 6985 (conditions
    // of use not satisfied) — the "reachable/retry case" pins:
    // a client retry (or a card that was already activated by a previous
    // attempt) must be treated as success, not failure, so it never
    // surfaces a spurious KeyActivationFailed for a key that is, in fact,
    // already active.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x44)
            return {{}, 0x69, 0x85};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.activate(pinInfo, 0x00, 0x00);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15KeyActivation, WrongP1P2IsRejectedAndMapsToFailureNotSuccess)
{
    // The double only ever accepts P1==0x00/P2==0x00; calling with
    // different values on purpose proves a form-rejection (6A86) reaches
    // `success=false`, not a silently-accepted activation.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x44)
            return (cmd.p1 == 0x00 && cmd.p2 == 0x00) ? APDUResponse{{}, 0x90, 0x00} : APDUResponse{{}, 0x6A, 0x86};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.activate(pinInfo, /*wrong on purpose=*/0x01, 0x02);
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15KeyActivation, ReferenceNotFoundSwMapsToFailure)
{
    // 6A88 (and by the same code path 6A81/6D00/anything else non-9000,
    // non-6985) is a genuine ACTIVATE failure — VERIFY succeeded but the
    // key ACTIVATE step failed (KeyActivationFailed, at the plugin layer).
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x44)
            return {{}, 0x6A, 0x88};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.activate(pinInfo, 0x00, 0x00);
    EXPECT_FALSE(result.success);
}

TEST(Pkcs15KeyActivation, VerifySignPinWrongValueMapsToRetryShapedFailure)
{
    // Proves the VERIFY-side fact activateSigningKey's classification
    // depends on: PKCS15Card::verifyPIN maps 63Cx to a retry-shaped
    // failure (success=false, retriesLeft=N), which
    // LibreSCRS::Plugin::classifyPinOutcome (reused verbatim, unchanged,
    // by every sibling override) turns into InvalidPin, attributed to the
    // SIGN PIN.
    FakePCSCConnection conn;
    conn.setResponder([](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x20 && !cmd.data.empty())
            return {{}, 0x63, 0xC5};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto result = card.verifyPIN(pinInfo, "wrongpin");
    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, 5);
    EXPECT_FALSE(result.blocked);
}

TEST(Pkcs15KeyActivation, IntraVerbDropAfterVerifyPropagatesAndReselectRecovers)
{
    // The plugin's activateSigningKey leak guard wraps VERIFY-then-ACTIVATE
    // in a try/catch: an intra-verb transport drop between the successful
    // VERIFY and the follow-up ACTIVATE must trigger a best-effort
    // security-state clear rather than leaving a verified SIGN PIN's state
    // dangling on the card. Same technique as
    // Pkcs15ChangeReferenceDataActivation's
    // PriorAuthFormIntraVerbDropAfterVerifyPropagatesAndReselectRecovers:
    // (1) the drop surfaces as a propagating exception — never silently
    // misread as an ACTIVATE-rejected SW — so the plugin's catch block has
    // something real to catch, and (2) a subsequent applet re-select (the
    // exact mechanism performSecStateClear's ReselectApplet variant uses)
    // recovers once the transport is back.
    bool dropSelect = false;

    FakePCSCConnection conn;
    conn.setResponder([&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) {
            if (dropSelect)
                return {{}, 0x6A, 0x82}; // applet not found — transport dropped
            return {{}, 0x90, 0x00};
        }
        if (cmd.ins == 0x20 && !cmd.data.empty()) // VERIFY (the SIGN PIN)
            return {{}, 0x90, 0x00};
        if (cmd.ins == 0x44) // ACTIVATE
            return {{}, 0x90, 0x00};
        return {{}, 0x6D, 0x00};
    });

    PlainChannel channel(conn, AppletAid{});
    pkcs15::PKCS15Card card(channel);
    auto pinInfo = makeUnblockTargetPinInfo(0x92);

    auto verifyResult = card.verifyPIN(pinInfo, "signpin1");
    ASSERT_TRUE(verifyResult.success);

    dropSelect = true; // simulate the intra-verb transport drop
    EXPECT_THROW(card.activate(pinInfo, 0x00, 0x00), std::runtime_error);

    dropSelect = false; // transport is back
    EXPECT_TRUE(card.selectApplet());
}

// ---------------------------------------------------------------------------
// pkcs15-plugin's activateTransportPin override, driven
// end-to-end (plugin .so via the registry) against the SAME
// AppletSuiteGen1 / unknown-family fixtures as getPINList
// above, plus the synthetic transportSignPinAodf() rig for the one
// reachable success form.
//
// The PIN is the one the caller names by its published id; an id that names
// no PIN of the card -- a reference it does not have, or one it has under
// another scope -- is a hard failure, never a fallback to some other PIN.
//
// The non-activatable fallback is the anti-hardcode proof: the REAL
// hardware-captured AppletSuiteGen1 Signature PIN (already personalized,
// pinFlags 0x48) resolves state=Operational, not Transport, so
// activateTransportPin correctly reports Unsupported for it even though
// the family's supportsTransportPin is true — proving the gate reads
// live evidence rather than merely the family flag. Critically, NO CHANGE
// REFERENCE DATA APDU reaches the wire in that case.
//
// The one-shot (P1=0x00) success path IS reachable today:
// AppletSuiteGen1's row already carries
// transportChangeP1=0x00 (the family table's ISO default), so a genuinely
// transport-state SIGN PIN (transportSignPinAodf) drives a real CHANGE
// REFERENCE DATA through the plugin. The P1=0x01 prior-auth form's
// VERIFY-then-CHANGE orchestration and its intra-verb-drop leak guard have
// no such reachable path (no real family sets transportChangeP1=0x01) —
// see the Pkcs15ChangeReferenceDataActivation card-verb-layer tests above
// for that coverage.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, ActivateTransportPinUnknownPinIdIsHardFailure)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Activate SelectorMiss Reader 0");
    LibreSCRS::Secure::String transport{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result =
        plugin->activateTransportPin(*rig.session, PinId{0x77, PinScope::Global, {}}, transport, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinReferenceUnderAnotherScopeIsHardFailure)
{
    // The card's one PIN is reference 0x92 of DF 0DF5. The same reference as
    // a PIN of the whole card, or of the application, is another PIN -- one
    // this card does not have -- and the transport PIN is not activated in
    // its place.
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1TransportSignRig("Pkcs15 Activate EmptySelector Reader 0");
    LibreSCRS::Secure::String transport{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    ASSERT_EQ(listedPinId(*plugin, *rig.session, "Sign PIN"), (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    for (const auto scope : {PinScope::Global, PinScope::Application}) {
        const auto result = plugin->activateTransportPin(*rig.session, PinId{0x92, scope, {}}, transport, newPin);
        EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    }
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinAlreadyOperationalSignPinFallsBackToUnsupported)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The real hardware-captured AppletSuiteGen1 Signature PIN is already
    // personalized (pinFlags 0x48: local + initialized) -> state=Operational,
    // not Transport, even though the family DOES support transport PINs in
    // general. The gate must read the credential's OWN evidence, never just
    // the family flag.
    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Activate AlreadyOperational Reader 0");
    LibreSCRS::Secure::String transport{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result = plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "Signature PIN"),
                                                     transport, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinUnknownFamilyFallsBackToUnsupported)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeUnknownRig("Pkcs15 Activate Unknown Reader 0");
    LibreSCRS::Secure::String transport{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result =
        plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "PIN"), transport, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinOneShotFormSucceedsAndSendsTransportThenNew)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1TransportSignRig("Pkcs15 Activate OneShot Reader 0");
    rig.card->acceptedChangeRefP1 = 0x00; // AppletSuiteGen1's transportChangeP1 (the family table's ISO default)

    // transportSignPinAodf's storedLength is 4 (minLength=4/storedLength=4/
    // maxLength=8): both values are exactly 4 chars so encodePIN neither
    // truncates nor pads either side, keeping the on-wire data assertion
    // below a direct, unambiguous concatenation.
    LibreSCRS::Secure::String transport{std::string_view{"8765"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result =
        plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "Sign PIN"), transport, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);

    const auto& log = rig.card->log;
    const auto it = std::find_if(log.begin(), log.end(), isChangeReferenceDataCmd);
    ASSERT_NE(it, log.end());
    EXPECT_EQ(it->p1, 0x00);
    EXPECT_EQ(it->p2, 0x92); // data-driven signPinRef from the AODF, not a constant
    const std::vector<std::uint8_t> expectedData = {'8', '7', '6', '5', '4', '3', '2', '1'};
    EXPECT_EQ(it->data, expectedData); // transport || new, concatenated raw
    // One-shot form: no separate VERIFY precedes the CHANGE.
    EXPECT_TRUE(std::none_of(log.begin(), log.end(), isRealVerify));
    // Exactly one CHANGE REFERENCE DATA reached the wire.
    EXPECT_EQ(std::count_if(log.begin(), log.end(), isChangeReferenceDataCmd), 1);
}

// ---------------------------------------------------------------------------
// pkcs15-plugin's activateSigningKey override, driven
// end-to-end (plugin .so via the registry) against the SAME
// AppletSuiteGen1 / unknown-family fixtures as getPINList/
// activateTransportPin above.
//
// The caller names the key to activate. These cards describe no key, so
// every identity names none: the request is refused as PluginError after the
// profile is read, whatever the family -- before any VERIFY, so no try of
// any PIN is spent, and before any ACTIVATE. A key the card does describe is
// covered next to the signing rigs (Pkcs15PluginKeyActivation), which carry
// keys.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, ActivateSigningKeyUnknownKeyIdIsRefusedOnAnUnknownFamily)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeUnknownRig("Pkcs15 ActivateKey Unknown Reader 0");
    LibreSCRS::Secure::String signPin{std::string_view{"1234"}};
    const auto result = plugin->activateSigningKey(*rig.session, noSuchKey(), signPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    // The AODF SELECT DOES reach the wire (readProfile runs first, to find
    // the key) — proving the call reached the override's own body rather
    // than the inherited base default.
    EXPECT_TRUE(std::any_of(rig.card->log.begin(), rig.card->log.end(), isSelectAodfFid));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isActivateCmd));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

TEST(Pkcs15PinLifecycle, ActivateSigningKeyUnknownKeyIdIsRefusedOnAppletSuiteGen1)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The AppletSuiteGen1 rig (hardware-captured AODF): the family row DOES
    // carry the ISO-default keyActivate bytes (still [HW-VERIFY]), and the
    // card has a signature PIN -- but the request names no key of the card,
    // and "this family can activate a key" never stands in for the key.
    auto rig = makeAppletSuiteGen1Rig("Pkcs15 ActivateKey AppletSuiteGen1 Reader 0");
    LibreSCRS::Secure::String signPin{std::string_view{"1234"}};
    const auto result = plugin->activateSigningKey(*rig.session, noSuchKey(), signPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    EXPECT_TRUE(std::any_of(rig.card->log.begin(), rig.card->log.end(), isSelectAodfFid));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isActivateCmd));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

// ---------------------------------------------------------------------------
// unblockPIN through the plugin: the refusals only.
//
// Coverage note (the same shape as the key-activation note above): an
// unblock is offered only for a family whose row carries a verified RESET
// RETRY COUNTER variant for the PIN's kind, and no family this plugin
// resolves has one -- so no call through the registry funnel gets past the
// "can this PIN be unblocked" gate, for any card, and there is no rig that
// would show a successful unblock here. What the override composes behind
// that gate is covered where it can be reached: whether the request fits
// the PIN (the unblocking PIN it names, a new value present or absent) by
// UnblockRequestRefusal.* over the pure function, the command's P1 and data
// shape by ResolveUnblockApdu.*, and the card verb with its status-word
// mapping by Pkcs15ResetRetryCounter.* above.
//
// Every refusal here comes after the profile is read and before anything
// else: no RESET RETRY COUNTER and no VERIFY, so no try of the PIN or of
// the unblocking code is spent.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, UnblockUnknownPinIdIsRefused)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The card's PUK is reference 0x93 of the whole card; no PIN of it is
    // reference 0x77. The unblocking code that IS on the card never makes
    // up for a PIN that is not.
    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Unblock UnknownPin Reader 0");
    LibreSCRS::Secure::String pukValue{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result = plugin->unblockPIN(*rig.session, PinId{0x77, PinScope::Global, {}},
                                           PinId{0x93, PinScope::Global, {}}, pukValue, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_FALSE(result.blocked);
    // The profile is read to find the PIN: the override ran, not the
    // inherited default.
    EXPECT_TRUE(std::any_of(rig.card->log.begin(), rig.card->log.end(), isSelectAodfFid));
    EXPECT_TRUE(noUnblockCommandSince(rig.card->log, 0));

    // The PIN the card does have, under a scope it does not have it in, is
    // another PIN: refused the same way.
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 4u);
    ASSERT_EQ(entries[1].id, (PinId{0x86, PinScope::Global, {}}));
    ASSERT_EQ(entries[2].id, (PinId{0x93, PinScope::Global, {}}));
    const auto mark = rig.card->log.size();
    const auto otherScope =
        plugin->unblockPIN(*rig.session, PinId{0x86, PinScope::Application, {}}, entries[2].id, pukValue, newPin);
    EXPECT_EQ(otherScope.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    EXPECT_TRUE(noUnblockCommandSince(rig.card->log, mark));
}

TEST(Pkcs15PinLifecycle, UnblockWithoutFamilyRowIsUnsupported)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // A card of no known family: the PIN is found, and the plugin has no
    // verified unblock command for it.
    auto rig = makeUnknownRig("Pkcs15 Unblock Unknown Reader 0");
    const auto pin = listedPinId(*plugin, *rig.session, "PIN");
    const auto mark = rig.card->log.size();
    LibreSCRS::Secure::String pukValue{std::string_view{"87654321"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result = plugin->unblockPIN(*rig.session, pin, PinId{0x02, PinScope::Global, {}}, pukValue, newPin);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_TRUE(noUnblockCommandSince(rig.card->log, mark));
}

TEST(Pkcs15PinLifecycle, UnblockNotUnblockableIsUnsupported)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The family row exists and the card chains its User PIN to the PUK, but
    // the row carries no verified unblock variant: the entry is not
    // unblockable, and "the card names a PUK" never stands in for that.
    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Unblock NotUnblockable Reader 0");
    const auto entries = plugin->getPINList(*rig.session);
    ASSERT_EQ(entries.size(), 4u);
    const auto& user = entries[1];
    const auto& puk = entries[2];
    ASSERT_EQ(user.kind, PinKind::UserPin);
    ASSERT_EQ(puk.kind, PinKind::Puk);
    ASSERT_FALSE(user.unblockable);
    const auto mark = rig.card->log.size();

    LibreSCRS::Secure::String pukValue{std::string_view{"87654321"}};
    for (const std::string_view newValue : {std::string_view{}, std::string_view{"4321"}}) {
        LibreSCRS::Secure::String newPin{newValue};
        const auto result = plugin->unblockPIN(*rig.session, user.id, puk.id, pukValue, newPin);
        EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
        EXPECT_EQ(result.retriesLeft, std::nullopt);
    }
    EXPECT_TRUE(noUnblockCommandSince(rig.card->log, mark));
}

// ---------------------------------------------------------------------------
// A PIN the card cannot store never reaches it, and never leaves the plugin
// as an exception: the change and activation paths refuse it like verifyPIN
// and sign do, before any APDU, so no try is spent on it.
// ---------------------------------------------------------------------------

TEST(Pkcs15PinLifecycle, ChangePinNewValueLongerThanTheCardStoresIsRefusedBeforeTheCard)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The AppletSuiteGen1 User PIN stores 6 characters.
    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Change LongNew Reader 0");
    LibreSCRS::Secure::String oldPin{std::string_view{"123456"}};
    LibreSCRS::Secure::String newPin{std::string_view{"1234567"}};
    LibreSCRS::Plugin::PINResult result;
    EXPECT_NO_THROW(
        result = plugin->changePIN(*rig.session, listedPinId(*plugin, *rig.session, "User PIN"), oldPin, newPin));
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}

TEST(Pkcs15PinLifecycle, ChangePinOldValueLongerThanTheCardStoresIsRefusedBeforeTheCard)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1Rig("Pkcs15 Change LongOld Reader 0");
    LibreSCRS::Secure::String oldPin{std::string_view{"1234567"}};
    LibreSCRS::Secure::String newPin{std::string_view{"654321"}};
    LibreSCRS::Plugin::PINResult result;
    EXPECT_NO_THROW(
        result = plugin->changePIN(*rig.session, listedPinId(*plugin, *rig.session, "User PIN"), oldPin, newPin));
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinValueLongerThanTheCardStoresIsRefusedBeforeTheCard)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // transportSignPinAodf stores 4 characters.
    auto rig = makeAppletSuiteGen1TransportSignRig("Pkcs15 Activate LongTransport Reader 0");
    rig.card->acceptedChangeRefP1 = 0x00;
    LibreSCRS::Secure::String transport{std::string_view{"87654"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    LibreSCRS::Plugin::PINResult result;
    EXPECT_NO_THROW(result = plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "Sign PIN"),
                                                          transport, newPin));
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isRealVerify));
}

// The transport value is the issuer's, not one the holder chose: the AODF's
// minLength/maxLength describe the PIN the holder sets, so only what the card
// can store bounds the transport value. A transport value shorter than the
// holder rule still reaches the card, as it did before the length check.
TEST(Pkcs15PinLifecycle, ActivateTransportPinValueShorterThanTheHolderRuleStillReachesTheCard)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // transportSignPinAodf: minLength 4, storedLength 4.
    auto rig = makeAppletSuiteGen1TransportSignRig("Pkcs15 Activate ShortTransport Reader 0");
    rig.card->acceptedChangeRefP1 = 0x00;
    LibreSCRS::Secure::String transport{std::string_view{"876"}};
    LibreSCRS::Secure::String newPin{std::string_view{"4321"}};
    const auto result =
        plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "Sign PIN"), transport, newPin);
    EXPECT_NE(result.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_EQ(std::count_if(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd), 1);
}

TEST(Pkcs15PinLifecycle, ActivateTransportPinNewValueLongerThanTheCardStoresIsRefusedBeforeTheCard)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeAppletSuiteGen1TransportSignRig("Pkcs15 Activate LongNew Reader 0");
    rig.card->acceptedChangeRefP1 = 0x00;
    LibreSCRS::Secure::String transport{std::string_view{"8765"}};
    LibreSCRS::Secure::String newPin{std::string_view{"43210"}};
    LibreSCRS::Plugin::PINResult result;
    EXPECT_NO_THROW(result = plugin->activateTransportPin(*rig.session, listedPinId(*plugin, *rig.session, "Sign PIN"),
                                                          transport, newPin));
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_TRUE(std::none_of(rig.card->log.begin(), rig.card->log.end(), isChangeReferenceDataCmd));
}
