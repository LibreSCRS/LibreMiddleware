// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// How the pkcs15-plugin finds the PIN a PIN operation names, driven
// end-to-end (plugin .so via the registry, real PKCS15Card parser path)
// against a scripted PKCS#15 card behind the PCSCConnection transmit filter
// on a detached CardSession -- no hardware, no PC/SC (the
// Pkcs15PinLifecycleTests harness). The scripted card additionally answers
// CHANGE REFERENCE DATA (INS 0x24) so a change reaching the wire is seen.
// Every APDU is recorded BY VALUE -- assertions scan value snapshots only
// and never hold pointers into the filter's state across transmits.
//
// Contract under test: a PIN operation works on the one PIN whose published
// id (PinStatusEntry::id) the caller names. An id that names no PIN of the
// card, or more than one, is refused as PluginError: finding the PIN reads
// the profile (SELECT / READ BINARY), and nothing else reaches the card.

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <session_access.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>

#include "ScriptedPkcs15Card.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <ios>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::detail::ChannelInjector;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::makeDetachedCardSession;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::kPinFlagInitialized;
using LibreSCRS::TestSupport::kPinFlagLocal;
using LibreSCRS::TestSupport::odfPointingAtAodf;
using LibreSCRS::TestSupport::pinRecord;
using LibreSCRS::TestSupport::pkcs15Aid;
using LibreSCRS::TestSupport::plainPinAodf;
using LibreSCRS::TestSupport::ScriptedPkcs15Card;
using LibreSCRS::TestSupport::tokenInfoWithLabel;

// A PIN operation takes the PIN's id and nothing a string converts to: there
// is no selector left for "the card's default PIN" to hide behind.
template <typename Selector>
concept NamesAPinToChange =
    requires(const CardPlugin& plugin, CardSession& session, Selector selector,
             const LibreSCRS::Secure::String& value) { plugin.changePIN(session, selector, value, value); };
template <typename Selector>
concept NamesAPinToActivate =
    requires(const CardPlugin& plugin, CardSession& session, Selector selector,
             const LibreSCRS::Secure::String& value) { plugin.activateTransportPin(session, selector, value, value); };
template <typename Selector>
concept NamesAPinToUnblock =
    requires(const CardPlugin& plugin, CardSession& session, Selector selector, const PinId& puk,
             const LibreSCRS::Secure::String& value) { plugin.unblockPIN(session, selector, puk, value, value); };
template <typename Selector>
concept NamesAnUnblockingPin =
    requires(const CardPlugin& plugin, CardSession& session, const PinId& pin, Selector selector,
             const LibreSCRS::Secure::String& value) { plugin.unblockPIN(session, pin, selector, value, value); };
static_assert(NamesAPinToChange<const PinId&> && NamesAPinToActivate<const PinId&>);
static_assert(NamesAPinToUnblock<const PinId&> && NamesAnUnblockingPin<const PinId&>);
static_assert(!NamesAPinToUnblock<std::string_view> && !NamesAPinToUnblock<const char*> &&
              !NamesAPinToUnblock<std::string>);
static_assert(!NamesAnUnblockingPin<std::string_view> && !NamesAnUnblockingPin<const char*> &&
              !NamesAnUnblockingPin<std::string>);
static_assert(!NamesAPinToChange<std::string_view> && !NamesAPinToChange<const char*> &&
              !NamesAPinToChange<std::string>);
static_assert(!NamesAPinToActivate<std::string_view> && !NamesAPinToActivate<const char*> &&
              !NamesAPinToActivate<std::string>);

// ---------------------------------------------------------------------------
// Scripted PKCS#15 card (the transmit-funnel test double).
// ---------------------------------------------------------------------------

/// The shared scripted card that also accepts CHANGE REFERENCE DATA, and
/// remembers which file was selected when each one arrived.
struct ChangePinCard : ScriptedPkcs15Card
{
    std::vector<std::uint16_t> selectedAtChange;

protected:
    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0x24) { // CHANGE REFERENCE DATA -- accepted as scripted
            selectedAtChange.push_back(selectedFid);
            return APDUResponse{{}, 0x90, 0x00};
        }
        return std::nullopt;
    }
};

bool isChangeReferenceData(const APDUCommand& cmd)
{
    return cmd.ins == 0x24;
}

/// SELECT and READ BINARY: all that finding a PIN may send.
bool isReadOnlyApdu(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 || cmd.ins == 0xB0;
}

constexpr std::uint16_t kApplicationDf = 0x5015;
constexpr std::uint16_t kOtherDf = 0x0DF5;

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

struct FakeCardRig
{
    std::shared_ptr<CardSession> session;
    std::shared_ptr<ChangePinCard> card;
};

FakeCardRig makeRigWithAodf(const std::string& readerName, std::vector<std::uint8_t> aodf,
                            const std::string& tokenLabel = "PKI Token")
{
    FakeCardRig rig;
    rig.session = makeDetachedCardSession(readerName);
    rig.card = std::make_shared<ChangePinCard>();
    rig.card->files = {
        {0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel(tokenLabel)}, {0x4408, std::move(aodf)}};
    rig.card->selectableDfs = {0x3F00, kApplicationDf, kOtherDf};

    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter([card = rig.card](const APDUCommand& cmd) { return (*card)(cmd); });

    // Pre-install a PlainChannel bound to the PKCS#15 AID so the plugin's
    // activateChannelFor takes the injected-channel fast path (the
    // detached session cannot run a real SELECT-based activation).
    ChannelInjector::installForTesting(*rig.session, std::make_unique<PlainChannel>(conn, pkcs15Aid()));
    return rig;
}

// Reference 0x06 twice: a PIN of the whole card and a local PIN of DF 0DF5.
std::vector<std::uint8_t> sameReferenceTwoScopesAodf()
{
    return joined({pinRecord("Card PIN", {0x01}, 0x06, kPinFlagInitialized, {0x3F, 0x00}),
                   pinRecord("DF PIN", {0x02}, 0x06, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x0D, 0xF5})});
}

// Two records that name the same PIN: reference 0x06 of the whole card.
std::vector<std::uint8_t> duplicatePinAodf()
{
    return joined({pinRecord("First", {0x01}, 0x06, kPinFlagInitialized, {0x3F, 0x00}),
                   pinRecord("Second", {0x02}, 0x06, kPinFlagInitialized, {0x3F, 0x00})});
}

constexpr std::uint8_t kApplicationPinReference = 0x85;

// One local PIN whose record carries the path of the application itself
// (3F00/5015, the default this card is worked in).
std::vector<std::uint8_t> applicationPathPinAodf()
{
    return pinRecord("Application PIN", {0x01}, kApplicationPinReference, kPinFlagLocal | kPinFlagInitialized,
                     {0x3F, 0x00, 0x50, 0x15});
}

std::shared_ptr<CardPlugin> loadPkcs15Plugin(CardPluginService& registry)
{
    for (const auto& p : registry.plugins()) {
        if (p->pluginId() == "pkcs15")
            return p;
    }
    return nullptr;
}

// The ids the plugin publishes for the card's PINs, in the list's order.
std::vector<PinId> publishedPinIds(const CardPlugin& plugin, CardSession& session)
{
    std::vector<PinId> ids;
    for (const auto& entry : plugin.getPINList(session))
        ids.push_back(entry.id);
    return ids;
}

std::vector<APDUCommand> changesSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    std::vector<APDUCommand> changes;
    std::copy_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(), std::back_inserter(changes),
                 isChangeReferenceData);
    return changes;
}

// Nothing but reading reached the card from @p mark on.
void expectOnlyReadingSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    for (std::size_t i = mark; i < log.size(); ++i)
        EXPECT_TRUE(isReadOnlyApdu(log[i]))
            << "non-read-only APDU reached the card: ins=0x" << std::hex << static_cast<int>(log[i].ins);
}

PINResult change(const CardPlugin& plugin, CardSession& session, const PinId& pin)
{
    const LibreSCRS::Secure::String oldPin{"1234"};
    const LibreSCRS::Secure::String newPin{"5678"};
    return plugin.changePIN(session, pin, oldPin, newPin);
}

PINResult activateTransport(const CardPlugin& plugin, CardSession& session, const PinId& pin)
{
    const LibreSCRS::Secure::String transport{"8765"};
    const LibreSCRS::Secure::String newPin{"5678"};
    return plugin.activateTransportPin(session, pin, transport, newPin);
}

// The unblocking code is named by an id the card does not have: a request
// that gets as far as that code is refused for it, so the outcome tells how
// far the request got.
PINResult unblock(const CardPlugin& plugin, CardSession& session, const PinId& pin)
{
    const LibreSCRS::Secure::String pukValue{"87654321"};
    const LibreSCRS::Secure::String newPin{"5678"};
    return plugin.unblockPIN(session, pin, PinId{0x77, PinScope::Global, {}}, pukValue, newPin);
}

} // namespace

// ---------------------------------------------------------------------------
// An id that names no PIN of the card is a refusal, not a fallback:
// PluginError with retriesLeft unset, not blocked, and nothing but the
// profile read on the wire (changing a PIN the caller did not name is never
// acceptable). A reference the card does have, under a scope it does not
// have it in, names no PIN either.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangePinSelector, UnknownPinIdIsRefusedWithoutApdu)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The card's one PIN: reference 0x01, of the whole card.
    const std::vector<PinId> unknown = {PinId{0x77, PinScope::Global, {}}, PinId{0x01, PinScope::Application, {}},
                                        PinId{0x01, PinScope::Df, {0x0D, 0xF5}}};
    int reader = 0;
    for (const auto& pin : unknown) {
        auto rig = makeRigWithAodf("Pkcs15 ChangePin Unknown Reader " + std::to_string(reader++), plainPinAodf());
        const auto result = change(*plugin, *rig.session, pin);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_EQ(result.retriesLeft, std::nullopt);
        EXPECT_FALSE(result.blocked);
        EXPECT_FALSE(rig.card->log.empty()) << "the profile is read to find the PIN";
        expectOnlyReadingSince(rig.card->log, 0);
    }
}

TEST(Pkcs15ChangePinSelector, ActivateTransportPinUnknownPinIdIsRefusedWithoutApdu)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeRigWithAodf("Pkcs15 Activate Unknown Reader 0", plainPinAodf());
    const auto result = activateTransport(*plugin, *rig.session, PinId{0x77, PinScope::Global, {}});

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(rig.card->log.empty()) << "the profile is read to find the PIN";
    expectOnlyReadingSince(rig.card->log, 0);

    // Control: the PIN the card does have is found, and only then is the
    // card family asked what it supports.
    auto control = makeRigWithAodf("Pkcs15 Activate Unknown Reader 1", plainPinAodf());
    EXPECT_EQ(activateTransport(*plugin, *control.session, PinId{0x01, PinScope::Global, {}}).outcome,
              PINResultOutcome::Unsupported);
}

// ---------------------------------------------------------------------------
// One reference byte under two scopes is two PINs. Each is changed under its
// own id only: the command carries the reference, and it is the DF the named
// PIN lives in that is selected when it arrives.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangePinSelector, SameReferenceTwoScopesChangesOnlyTheNamedOne)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const PinId cardPin{0x06, PinScope::Global, {}};
    const PinId dfPin{0x06, PinScope::Df, {0x0D, 0xF5}};
    const struct
    {
        PinId pin;
        std::uint16_t selected;
    } cases[] = {{dfPin, kOtherDf}, {cardPin, 0x3F00}};

    int reader = 0;
    for (const auto& c : cases) {
        auto rig = makeRigWithAodf("Pkcs15 ChangePin TwoScopes Reader " + std::to_string(reader++),
                                   sameReferenceTwoScopesAodf());
        ASSERT_EQ(publishedPinIds(*plugin, *rig.session), (std::vector<PinId>{cardPin, dfPin}));
        const auto mark = rig.card->log.size();

        const auto result = change(*plugin, *rig.session, c.pin);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        const auto changes = changesSince(rig.card->log, mark);
        ASSERT_EQ(changes.size(), 1u);
        EXPECT_EQ(changes[0].p2, 0x06);
        EXPECT_EQ(changes[0].data.size(), 8u); // old + new at the stored length
        ASSERT_EQ(rig.card->selectedAtChange.size(), 1u);
        EXPECT_EQ(rig.card->selectedAtChange[0], c.selected) << "the change arrived in another PIN's DF";
    }
}

// ---------------------------------------------------------------------------
// Two records of the card under one id: the id names both, so it names
// neither, and no PIN is changed.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangePinSelector, DuplicatePinIdIsRefused)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = makeRigWithAodf("Pkcs15 ChangePin Duplicate Reader 0", duplicatePinAodf());
    const PinId both{0x06, PinScope::Global, {}};
    ASSERT_EQ(publishedPinIds(*plugin, *rig.session), (std::vector<PinId>{both, both}));
    const auto mark = rig.card->log.size();

    const auto result = change(*plugin, *rig.session, both);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    expectOnlyReadingSince(rig.card->log, mark);
    EXPECT_EQ(activateTransport(*plugin, *rig.session, both).outcome, PINResultOutcome::PluginError);
    expectOnlyReadingSince(rig.card->log, mark);
}

// ---------------------------------------------------------------------------
// A PIN whose record carries the application's own path is published as a
// PIN of the application, and every PIN operation finds it under exactly that
// published id. The same PIN spelled as a PIN of a DF with the application's
// path is another name: it finds nothing.
// ---------------------------------------------------------------------------

namespace {

struct PinVerb
{
    const char* name;
    PINResult (*call)(const CardPlugin&, CardSession&, const PinId&);
    /// What this card answers once the PIN is found.
    PINResultOutcome found;
    /// Whether a found PIN means a CHANGE REFERENCE DATA on this card.
    bool changes;
    /// The EF.TokenInfo label of the card: what its family is told by.
    const char* tokenLabel = "PKI Token";
    /// Whether a found PIN still sends nothing but reads on this card.
    bool readsOnly = false;
};

std::ostream& operator<<(std::ostream& os, const PinVerb& verb)
{
    return os << verb.name;
}

class Pkcs15ChangePinSelectorVerb : public ::testing::TestWithParam<PinVerb>
{};

} // namespace

TEST_P(Pkcs15ChangePinSelectorVerb, PublishedPinIdResolves)
{
    const auto& verb = GetParam();
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    {
        auto rig = makeRigWithAodf(std::string{"Pkcs15 Published PinId Reader "} + verb.name, applicationPathPinAodf(),
                                   verb.tokenLabel);
        const auto ids = publishedPinIds(*plugin, *rig.session);
        ASSERT_EQ(ids, (std::vector<PinId>{PinId{kApplicationPinReference, PinScope::Application, {}}}));
        const auto mark = rig.card->log.size();

        const auto result = verb.call(*plugin, *rig.session, ids[0]);

        EXPECT_EQ(result.outcome, verb.found);
        EXPECT_NE(result.outcome, PINResultOutcome::PluginError) << "the published id named no PIN";
        const auto changes = changesSince(rig.card->log, mark);
        if (verb.changes) {
            ASSERT_EQ(changes.size(), 1u);
            EXPECT_EQ(changes[0].p2, kApplicationPinReference);
        } else {
            EXPECT_TRUE(changes.empty());
        }
        if (verb.readsOnly)
            expectOnlyReadingSince(rig.card->log, mark);
    }
    {
        auto rig = makeRigWithAodf(std::string{"Pkcs15 Unpublished PinId Reader "} + verb.name,
                                   applicationPathPinAodf(), verb.tokenLabel);
        const PinId dfForm{kApplicationPinReference, PinScope::Df, {0x50, 0x15}};

        const auto result = verb.call(*plugin, *rig.session, dfForm);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(rig.card->log.empty()) << "the profile is read to find the PIN";
        expectOnlyReadingSince(rig.card->log, 0);
    }
}

INSTANTIATE_TEST_SUITE_P(
    , Pkcs15ChangePinSelectorVerb,
    ::testing::Values(PinVerb{"changePIN", &change, PINResultOutcome::Ok, true},
                      PinVerb{"activateTransportPin", &activateTransport, PINResultOutcome::Unsupported, false},
                      // A card of a family that has a row, none of whose PINs
                      // is unblockable: the PIN is found, and the request is
                      // then refused as one the card has no operation for --
                      // with no RESET RETRY COUNTER and no VERIFY.
                      PinVerb{"unblockPIN", &unblock, PINResultOutcome::Unsupported, false, "SSCDv1 PACE MD", true}),
    [](const ::testing::TestParamInfo<PinVerb>& info) { return std::string{info.param.name}; });
