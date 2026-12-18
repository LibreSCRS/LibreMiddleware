// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// What the map says about keys and PINs. First the rows of the state table,
// from made-up plugin records; then the whole discovery over a scripted card
// behind the real pkcs15 plugin, read the way the tool reads a card: state
// through the plugin first, the file walk on the raw connection after.

#include "../cardedge_protocol_constants.h"
#include "card_scanner.h"
#include "card_state.h"
#include "output_formatter.h"
#include "scaffold_generator.h"

#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/SmartCard/TransportError.h>

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include "Pkcs15CardStateRig.h"

#include <apdu.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

using card_mapper::CardState;
using card_mapper::DataFile;
using card_mapper::TagInfo;
using LibreSCRS::Certificate::PublicKeyAlgorithm;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::kSignaturePinId;
using LibreSCRS::TestSupport::kUnblockingPinId;
using LibreSCRS::TestSupport::kUserPinId;
using LibreSCRS::TestSupport::LoadedPlugin;
using LibreSCRS::TestSupport::measuredCardWithKeys;
using LibreSCRS::TestSupport::measuredRig;

bool has(const std::string& text, std::string_view needle)
{
    return text.find(needle) != std::string::npos;
}

KeyData p384Key()
{
    KeyData key;
    key.keyInfo.algorithm = PublicKeyAlgorithm::ECDSA;
    key.keyInfo.bitLength = 384;
    key.keyInfo.curveOid = "secp384r1";
    key.cardId = {0x46};
    key.protection = KeyProtection::Pin;
    key.pin = kSignaturePinId;
    return key;
}

PinStatusEntry transportPin()
{
    PinStatusEntry pin;
    pin.id = kSignaturePinId;
    pin.unblockedBy = kUnblockingPinId;
    pin.state = PinState::Transport;
    pin.retriesLeft = 3;
    pin.retriesMax = 3;
    pin.unblocksLeft = 20;
    pin.canChange = true;
    pin.unblockable = true;
    return pin;
}

// --- the rows ---------------------------------------------------------------

// The rows of the state table; fails the test when there is not one table.
std::vector<TagInfo> stateRows(const CardState& state)
{
    const auto tables = card_mapper::stateTable(state);
    EXPECT_EQ(tables.size(), 1u);
    if (tables.size() != 1)
        return {};
    EXPECT_EQ(tables.front().name, "PIN and key state from the card");
    return tables.front().tags;
}

TEST(CardStateRows, EcKeyIsNamedByItsCurveAndSize)
{
    const auto row = card_mapper::describeKey(p384Key());

    EXPECT_TRUE(has(row, "EC 384-bit")) << row;
    EXPECT_TRUE(has(row, "curve secp384r1")) << row;
    EXPECT_FALSE(has(row, "RSA")) << row;
}

TEST(CardStateRows, RsaKeyIsNamedBySize)
{
    KeyData key;
    key.keyInfo.algorithm = PublicKeyAlgorithm::RSA;
    key.keyInfo.bitLength = 2048;
    const auto row = card_mapper::describeKey(key);

    EXPECT_TRUE(has(row, "RSA 2048-bit")) << row;
    EXPECT_FALSE(has(row, "curve")) << row;
}

TEST(CardStateRows, KeySizeThatIsNotKnownIsNotPrintedAsZero)
{
    KeyData key;
    key.keyInfo.algorithm = PublicKeyAlgorithm::ECDSA;
    const auto row = card_mapper::describeKey(key);

    EXPECT_TRUE(has(row, "size unknown")) << row;
    EXPECT_FALSE(has(row, "0")) << row;
}

TEST(CardStateRows, DeactivatedKeySaysSoAndWhoCanActivateIt)
{
    auto key = p384Key();
    key.activationPending = true;
    key.activatable = true;
    EXPECT_TRUE(has(card_mapper::describeKey(key), "activation pending, the holder can activate it"));
    EXPECT_TRUE(has(card_mapper::describeKey(key), "PIN 0x92 (DF 0DF5)"));

    key.activatable = false;
    EXPECT_TRUE(has(card_mapper::describeKey(key), "activation pending, not activatable here"));

    key.activationPending = false;
    EXPECT_TRUE(has(card_mapper::describeKey(key), "no activation pending"));
}

TEST(CardStateRows, TransportPinShowsStateCountersAndOffers)
{
    auto pin = transportPin();
    pin.activatable = true;

    const auto counters = card_mapper::describePinCounters(pin);
    EXPECT_TRUE(has(counters, "retries 3/3")) << counters;
    EXPECT_TRUE(has(counters, "unblocks left 20")) << counters;
    EXPECT_TRUE(has(counters, "unblocked by 0x93")) << counters;
    EXPECT_TRUE(has(counters, "change offered: yes")) << counters;
    EXPECT_TRUE(has(counters, "unblock offered: yes")) << counters;
    EXPECT_TRUE(has(counters, "activation offered: yes")) << counters;
    // Uses are shown for a PIN that counts them, and only for that one.
    EXPECT_FALSE(has(counters, "uses")) << counters;
    pin.usesLeft = 30;
    pin.usesMax = 30;
    EXPECT_TRUE(has(card_mapper::describePinCounters(pin), "uses 30/30"));
}

TEST(CardStateRows, CounterTheCardDidNotGiveIsADashNeverZero)
{
    PinStatusEntry pin;
    pin.id = kUserPinId;
    pin.retriesMax = 3;
    auto counters = card_mapper::describePinCounters(pin);
    EXPECT_TRUE(has(counters, "retries -/3")) << counters;

    pin.retriesMax.reset();
    counters = card_mapper::describePinCounters(pin);
    EXPECT_TRUE(has(counters, "retries -/-")) << counters;
    EXPECT_FALSE(has(counters, "0")) << counters;

    // A counter that is known to be zero is a different card.
    pin.retriesLeft = 0;
    pin.retriesMax = 3;
    EXPECT_TRUE(has(card_mapper::describePinCounters(pin), "retries 0/3"));
}

// Every record the plugin published is one row, named the way the plugin
// names it. PINs that share a reference stay apart by their scope: nothing
// is matched against a directory record, so nothing can be matched wrongly.
TEST(CardStateRows, TableHasOneRowPerRecordNamedByThePlugin)
{
    CardState state;
    state.read = true;
    state.pins = {transportPin(), transportPin(), transportPin(), PinStatusEntry{}};
    state.pins[0].label = "Signature PIN";
    state.pins[1].id.dfPath = {0x0D, 0xF6};
    state.pins[2].id = PinId{0x92, PinScope::Application, {}};
    state.pins[2].state = PinState::Operational;
    state.pins[3].id = PinId{0x92, PinScope::Global, {}};
    state.keys = {p384Key(), p384Key()};
    state.keys[0].label = "Signature key";
    state.keys[0].activationPending = true;
    state.keys[0].activatable = true;
    state.keys[1].cardId = {0x0A, 0x47};

    const auto rows = stateRows(state);
    ASSERT_EQ(rows.size(), 6u);

    EXPECT_EQ(rows[0].fieldKey, "pin");
    EXPECT_EQ(rows[0].name, "Signature PIN");
    EXPECT_EQ(rows[0].type, "state: Transport");
    EXPECT_TRUE(rows[0].example.starts_with("ref=0x92 (DF 0DF5), retries 3/3")) << rows[0].example;
    EXPECT_TRUE(rows[1].example.starts_with("ref=0x92 (DF 0DF6), ")) << rows[1].example;
    EXPECT_TRUE(rows[2].example.starts_with("ref=0x92 (application), ")) << rows[2].example;
    EXPECT_EQ(rows[2].type, "state: Operational");
    EXPECT_TRUE(rows[3].example.starts_with("ref=0x92, ")) << rows[3].example;
    // A state the card did not give is Unknown, its counters dashes.
    EXPECT_EQ(rows[3].type, "state: Unknown");
    EXPECT_TRUE(has(rows[3].example, "retries -/-")) << rows[3].example;

    EXPECT_EQ(rows[4].fieldKey, "key");
    EXPECT_EQ(rows[4].name, "Signature key");
    EXPECT_EQ(rows[4].type, "private key");
    EXPECT_TRUE(rows[4].example.starts_with("id=46, EC 384-bit, curve secp384r1; PIN 0x92 (DF 0DF5); activation "
                                            "pending, the holder can activate it"))
        << rows[4].example;
    EXPECT_TRUE(rows[5].example.starts_with("id=0A47, ")) << rows[5].example;
    EXPECT_TRUE(has(rows[5].example, "no activation pending")) << rows[5].example;

    // A PIN reference is not a data element's tag, and a key has none: a
    // number in that column would become a tag constant in a scaffold.
    for (const auto& row : rows)
        EXPECT_TRUE(row.tagless) << row.example;
}

// The plugin answers a list it could not read with an empty one. A list that
// came back empty beside one that did not is shown as not read, never as a
// card without PINs, or without keys.
TEST(CardStateRows, ListThatCameBackEmptyIsShownAsNotRead)
{
    CardState keysOnly;
    keysOnly.read = true;
    keysOnly.keys = {p384Key()};
    auto rows = stateRows(keysOnly);
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_EQ(rows[0].fieldKey, "pin");
    EXPECT_EQ(rows[0].type, "state: not read");
    EXPECT_EQ(rows[0].example, "the pkcs15 plugin returned no PIN");
    EXPECT_EQ(rows[1].fieldKey, "key");
    EXPECT_EQ(rows[1].type, "private key");

    CardState pinsOnly;
    pinsOnly.read = true;
    pinsOnly.pins = {transportPin()};
    rows = stateRows(pinsOnly);
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_EQ(rows[0].type, "state: Transport");
    EXPECT_EQ(rows[1].fieldKey, "key");
    EXPECT_EQ(rows[1].type, "state: not read");
    EXPECT_EQ(rows[1].example, "the pkcs15 plugin returned no key");
}

// A state that was not read has no table to misread; the overview says why.
TEST(CardStateRows, StateThatWasNotReadHasNoTable)
{
    CardState unread;
    unread.whyNotRead = "another client holds the card";
    // Records in a state marked unread are not shown either.
    unread.pins = {transportPin()};

    EXPECT_TRUE(card_mapper::stateTable(unread).empty());
    EXPECT_TRUE(has(card_mapper::describeStateSource(unread), "not read (another client holds the card)"));
    EXPECT_TRUE(has(card_mapper::describeStateSource(CardState{}), "not read (no state phase ran)"));

    CardState read;
    read.read = true;
    EXPECT_TRUE(has(card_mapper::describeStateSource(read), "read from the card through the pkcs15 plugin"));
}

// Where the table goes: into every document whose directory was mapped, into
// the first one when none was, and nowhere when there is no document. Only a
// document that got the table says to look for it.
TEST(CardStateRows, OnlyADocumentThatCarriesTheTablePointsAtIt)
{
    using card_mapper::AppletInfo;
    constexpr std::string_view see = "; see \"PIN and key state from the card\" below";
    CardState state;
    state.read = true;
    state.pins = {transportPin()};
    const std::vector<std::size_t> mapped = {1, 2}, none;

    std::vector<AppletInfo> applets(3);
    EXPECT_TRUE(card_mapper::showState(applets, mapped, state));
    EXPECT_TRUE(applets[0].cardState.empty());
    EXPECT_TRUE(applets[0].dataFiles.empty());
    for (const auto at : mapped) {
        EXPECT_TRUE(applets[at].cardState.ends_with(see)) << applets[at].cardState;
        ASSERT_EQ(applets[at].dataFiles.size(), 1u);
        EXPECT_EQ(applets[at].dataFiles[0].name, "PIN and key state from the card");
    }

    applets.assign(2, AppletInfo{});
    EXPECT_TRUE(card_mapper::showState(applets, none, state));
    EXPECT_TRUE(applets[0].cardState.ends_with(see)) << applets[0].cardState;
    EXPECT_EQ(applets[0].dataFiles.size(), 1u);
    EXPECT_TRUE(applets[1].cardState.empty());
    EXPECT_TRUE(applets[1].dataFiles.empty());

    applets.clear();
    EXPECT_FALSE(card_mapper::showState(applets, none, state));

    // Not read: the mapped documents say so, and point at no table.
    CardState unread;
    unread.whyNotRead = "another client holds the card";
    applets.assign(3, AppletInfo{});
    EXPECT_FALSE(card_mapper::showState(applets, mapped, unread));
    EXPECT_TRUE(has(applets[1].cardState, "not read (another client holds the card)")) << applets[1].cardState;
    EXPECT_FALSE(has(applets[1].cardState, "see ")) << applets[1].cardState;
    EXPECT_TRUE(applets[1].dataFiles.empty());
    EXPECT_FALSE(card_mapper::showState(applets, none, unread));
    EXPECT_TRUE(applets[0].cardState.empty());
}

TEST(CardStateRows, TracesOfBothPhasesAreKeptApart)
{
    EXPECT_EQ(card_mapper::joinTraces({}, {}), "");
    const auto both = card_mapper::joinTraces(">> A\n", ">> B\n");
    EXPECT_LT(both.find("state phase"), both.find(">> A"));
    EXPECT_LT(both.find(">> A"), both.find("file walk"));
    EXPECT_LT(both.find("file walk"), both.find(">> B"));
    EXPECT_FALSE(has(card_mapper::joinTraces(">> A\n", {}), "file walk"));
}

// --- the state phase that cannot run ----------------------------------------

// Whatever keeps the state from being read is an answer, not an exception:
// the file walk that follows must still run.
TEST(CardStatePhase, DirectoryWithoutPluginsLeavesTheStateUnread)
{
    const auto empty = std::filesystem::path(testing::TempDir()) / "card_mapper_no_plugins";
    std::filesystem::create_directories(empty);

    const auto state = card_mapper::readCardState("No Such Reader", empty, false);

    EXPECT_FALSE(state.read);
    EXPECT_TRUE(has(state.whyNotRead, "no plugins found")) << state.whyNotRead;
    // The reason is printed in the document; where the build tree is, is not.
    EXPECT_FALSE(has(state.whyNotRead, empty.string())) << state.whyNotRead;
    EXPECT_TRUE(state.pins.empty());
    EXPECT_TRUE(state.keys.empty());
}

TEST(CardStatePhase, ReaderThatDoesNotOpenLeavesTheStateUnread)
{
    const auto state = card_mapper::readCardState("No Such Reader", std::filesystem::path(PLUGIN_DIR), false);

    EXPECT_FALSE(state.read);
    EXPECT_FALSE(state.whyNotRead.empty());
    EXPECT_TRUE(state.pins.empty());
    EXPECT_TRUE(state.keys.empty());
}

// --- what the state phase sends -----------------------------------------------

// The scripted card's answer to one command, as a traced session's next hop.
card_mapper::Transmit answeredBy(const std::shared_ptr<LibreSCRS::TestSupport::ScriptedSdoCard>& card)
{
    return [card](const APDUCommand& cmd) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
        return (*card)(cmd);
    };
}

// Every plugin of the build tree is loaded, and only pkcs15 is asked: no
// other plugin's probe reaches the card. A SELECT by name of anything but
// the PKCS#15 application is another plugin looking for its own.
TEST(CardStatePhase, OnlyThePkcs15PluginSendsCommands)
{
    const CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    ASSERT_GT(registry.size(), 1u) << "the test needs the other plugins loaded to mean anything";
    auto rig = measuredRig("Mapper Reader (state phase)", measuredCardWithKeys());

    const auto state = card_mapper::readCardState(*rig.session, registry);

    ASSERT_TRUE(state.read) << state.whyNotRead;
    EXPECT_EQ(state.pins.size(), 4u);
    EXPECT_EQ(state.keys.size(), 2u);
    ASSERT_FALSE(rig.card->log.empty());
    std::set<std::uint8_t> instructions;
    for (const auto& cmd : rig.card->log) {
        instructions.insert(cmd.ins);
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04) {
            EXPECT_EQ(cmd.data, cardedge::protocol::AID_PKCS15) << "a SELECT by name of another application";
        }
    }
    // What the README lists for a card that publishes its counters: SELECT,
    // READ BINARY, GET DATA. Nothing that presents a value or changes the card.
    const std::set<std::uint8_t> reads = {0xA4, 0xB0, 0xCA, 0xCB};
    EXPECT_TRUE(std::ranges::includes(reads, instructions));
}

// A plugin answers a read that failed under it with empty lists. Nothing was
// read then, and the map must not say the card was read and holds nothing.
TEST(CardStatePhase, ReadThatFailsUnderThePluginIsNotARead)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Mapper Reader (transport fails)", measuredCardWithKeys());
    LibreSCRS::SmartCard::Internal::connectionOf(*rig.session)
        .setTransmitFilter([](const APDUCommand&) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            return std::unexpected(LibreSCRS::SmartCard::TransportError{
                LibreSCRS::SmartCard::TransportError::Kind::CardReset, "the card was reset"});
        });

    const auto state = card_mapper::readCardState(*rig.session, *host.plugin);

    EXPECT_FALSE(state.read);
    EXPECT_TRUE(has(state.whyNotRead, "no PIN and no key")) << state.whyNotRead;
    EXPECT_TRUE(has(card_mapper::describeStateSource(state), "not read (")) << card_mapper::describeStateSource(state);
    EXPECT_TRUE(card_mapper::stateTable(state).empty());
}

// Asked for a trace, the phase keeps every command the card saw, and the
// document shows them: a trace of the file walk alone would hide this phase.
TEST(CardStatePhase, TraceHoldsEveryCommandOfThePhase)
{
    const CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto rig = measuredRig("Mapper Reader (traced)", measuredCardWithKeys());

    const auto state = card_mapper::readCardState(*rig.session, registry, true, answeredBy(rig.card));

    ASSERT_TRUE(state.read) << state.whyNotRead;
    const auto sent = rig.card->log.size();
    ASSERT_GT(sent, 0u);
    std::size_t traced = 0;
    for (auto at = state.trace.find(">> "); at != std::string::npos; at = state.trace.find(">> ", at + 1))
        ++traced;
    EXPECT_EQ(traced, sent);

    // Untraced, nothing is kept.
    auto quiet = measuredRig("Mapper Reader (untraced)", measuredCardWithKeys());
    EXPECT_TRUE(card_mapper::readCardState(*quiet.session, registry).trace.empty());

    // The connection answers again after the phase, and the document carries its trace.
    const auto result =
        card_mapper::discoverCard(LibreSCRS::SmartCard::Internal::connectionOf(*rig.session), false, state);
    ASSERT_FALSE(result.detectedApplets.empty());
    const auto doc = card_mapper::formatAppletDoc(result.detectedApplets.front());
    EXPECT_TRUE(has(doc, "## APDU Trace")) << doc;
    EXPECT_TRUE(has(doc, "-- state phase: the pkcs15 plugin over a card session --")) << doc;
    EXPECT_TRUE(has(doc, state.trace)) << doc;
}

// --- the whole discovery ----------------------------------------------------

// The document of the PKCS#15 application of @p card, discovered the way the
// tool does it. The card has a signature PIN in transport mode, a deactivated
// P-384 signature key and an active 2048-bit RSA key.
card_mapper::ScanResult discovered(const LibreSCRS::TestSupport::ScriptedSdoCard& card, bool withState,
                                   const std::function<void(CardState&)>& amend = {})
{
    LoadedPlugin host;
    EXPECT_NE(host.plugin, nullptr);
    if (host.plugin == nullptr)
        return {};
    auto rig = measuredRig("Mapper Reader", card);

    auto state = withState ? card_mapper::readCardState(*rig.session, *host.plugin) : CardState{};
    if (amend)
        amend(state);
    return card_mapper::discoverCard(LibreSCRS::SmartCard::Internal::connectionOf(*rig.session), false, state);
}

// The same, as the text of its documents, one after the other.
std::string discoveredDocument(const LibreSCRS::TestSupport::ScriptedSdoCard& card, bool withState,
                               const std::function<void(CardState&)>& amend = {})
{
    std::string all;
    for (const auto& applet : discovered(card, withState, amend).detectedApplets)
        all += card_mapper::formatAppletDoc(applet);
    return all;
}

// The line of @p document that mentions @p needle; empty when none does.
std::string lineWith(const std::string& document, std::string_view needle)
{
    const auto at = document.find(needle);
    if (at == std::string::npos)
        return {};
    const auto from = document.rfind('\n', at);
    const auto to = document.find('\n', at);
    return document.substr(from == std::string::npos ? 0 : from + 1,
                           to == std::string::npos ? std::string::npos : to - (from + 1));
}

// The heading alone on its line: the table is no file, and shows no file ID.
constexpr std::string_view kStateTable = "### PIN and key state from the card\n";

// The part of @p document from the state table on; empty when it has none.
std::string stateTableOf(const std::string& document)
{
    const auto at = document.find(kStateTable);
    return at == std::string::npos ? std::string{} : document.substr(at);
}

// The part of @p document before the state table: the directory rows.
std::string directoryPartOf(const std::string& document)
{
    return document.substr(0, document.find(kStateTable));
}

std::size_t count(const std::string& text, std::string_view needle)
{
    std::size_t n = 0;
    for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
        ++n;
    return n;
}

// The directory rows are the directory's: no type, size, state or counter
// from the plugin is merged into them, and nothing of the old claims is left.
TEST(CardMapperDiscover, DirectoryRowsCarryOnlyWhatTheDirectorySays)
{
    const auto doc = discoveredDocument(measuredCardWithKeys(), true);
    const auto directory = directoryPartOf(doc);

    // A key row carries the iD the state table names the key by, and the
    // type the record claims, labelled as the record's.
    EXPECT_TRUE(has(lineWith(directory, "(0DF5) \xe2\x80\x94 "), "id=46, EC per directory record")) << directory;
    EXPECT_TRUE(has(directory, "id=47, ")) << directory;
    EXPECT_FALSE(has(doc, "RSA-")) << doc;
    EXPECT_FALSE(has(doc, ", 0b)")) << doc;
    EXPECT_FALSE(has(doc, "0-bit")) << doc;
    EXPECT_FALSE(has(directory, "curve")) << directory;
    EXPECT_FALSE(has(directory, "activation")) << directory;

    const auto pin = lineWith(directory, "ref=0x92, local=true");
    // A PIN reference is not a data element's tag, here as in the state table.
    EXPECT_TRUE(has(pin, "| - | pin | Signature PIN | AODF record |")) << pin;
    // What the directory wrote down at personalisation is labelled as that.
    EXPECT_TRUE(has(pin, "AODF pinFlags initialized:")) << pin;
    EXPECT_FALSE(has(directory, "state:")) << directory;
    EXPECT_FALSE(has(directory, "retries")) << directory;
    EXPECT_FALSE(has(directory, "transport")) << directory;
    EXPECT_FALSE(has(directory, "Transport")) << directory;
    EXPECT_FALSE(has(doc, "tries=")) << doc;
}

TEST(CardMapperDiscover, StateTableNamesKeysByThePublicKeyTheCardHolds)
{
    const auto table = stateTableOf(discoveredDocument(measuredCardWithKeys(), true));

    const auto signatureKey = lineWith(table, "EC 384-bit, curve secp384r1");
    EXPECT_TRUE(has(signatureKey, "| - | key |")) << table;
    EXPECT_TRUE(has(signatureKey, "PIN 0x92 (DF 0DF5)")) << signatureKey;
    EXPECT_TRUE(has(signatureKey, "activation pending, the holder can activate it")) << signatureKey;
    const auto authenticationKey = lineWith(table, "RSA 2048-bit");
    EXPECT_TRUE(has(authenticationKey, "no activation pending")) << authenticationKey;
}

TEST(CardMapperDiscover, StateTableShowsTheTransportPinWithItsCounters)
{
    const auto doc = discoveredDocument(measuredCardWithKeys(), true);

    const auto row = lineWith(stateTableOf(doc), "ref=0x92 (DF 0DF5)");
    EXPECT_TRUE(has(row, "| - | pin |")) << row;
    EXPECT_TRUE(has(row, "state: Transport")) << row;
    EXPECT_TRUE(has(row, "retries 3/3")) << row;
    EXPECT_TRUE(has(row, "unblocks left 20")) << row;
    EXPECT_TRUE(has(row, "unblocked by 0x93")) << row;
    EXPECT_TRUE(has(doc, "read from the card through the pkcs15 plugin")) << doc;
}

TEST(CardMapperDiscover, PinTheCardDoesNotShowHasUnknownCounters)
{
    auto card = measuredCardWithKeys();
    // The card refuses to show the user PIN's object.
    card.objects[LibreSCRS::TestSupport::ScriptedSdoCard::kMf][0x06].closed = true;
    const auto table = stateTableOf(discoveredDocument(card, true));

    const auto row = lineWith(table, "ref=0x86");
    EXPECT_TRUE(has(row, "state: Unknown")) << row;
    EXPECT_TRUE(has(row, "retries -/")) << row;
    EXPECT_FALSE(has(row, "retries 0")) << row;
}

// The plugin's records are shown as the plugin gave them, whatever the
// directory says: a record that names another DF than the directory row
// changes the table and leaves the directory row as it was.
TEST(CardMapperDiscover, PluginRecordChangesTheTableAndNoDirectoryRow)
{
    const auto plain = discoveredDocument(measuredCardWithKeys(), true);
    const auto doc = discoveredDocument(measuredCardWithKeys(), true, [](CardState& state) {
        for (auto& pin : state.pins) {
            if (pin.id == kSignaturePinId)
                pin.id.dfPath = {0x0D, 0xF6};
        }
    });

    EXPECT_EQ(directoryPartOf(doc), directoryPartOf(plain));
    EXPECT_TRUE(has(lineWith(stateTableOf(doc), "ref=0x92 (DF 0DF6)"), "state: Transport")) << doc;
    EXPECT_EQ(count(doc, kStateTable), 1u) << doc;
    EXPECT_EQ(count(plain, kStateTable), 1u) << plain;
}

// A PIN list that came back empty while the keys were read: the directory
// still lists the PINs, and the table says their state was not read.
TEST(CardMapperDiscover, PinListThatCameBackEmptyIsNotRead)
{
    const auto doc = discoveredDocument(measuredCardWithKeys(), true, [](CardState& state) { state.pins.clear(); });
    const auto table = stateTableOf(doc);

    EXPECT_TRUE(has(table, "| - | pin | - | state: not read | the pkcs15 plugin returned no PIN |")) << table;
    EXPECT_TRUE(has(table, "EC 384-bit, curve secp384r1")) << table;
    EXPECT_FALSE(has(doc, "not published")) << doc;
    EXPECT_TRUE(has(directoryPartOf(doc), "ref=0x92, local=true")) << doc;
}

constexpr std::string_view kSeeStateTable = "see \"PIN and key state from the card\"";

// The directory of applications (EF.DIR) of a card that lists its PKCS#15
// application twice, at two paths: two documents come of it.
void listTwice(LibreSCRS::TestSupport::ScriptedSdoCard& card)
{
    std::vector<std::uint8_t> dir;
    for (const std::vector<std::uint8_t>& path : {std::vector<std::uint8_t>{0x3F, 0x00}, {0x3F, 0x00, 0x50, 0x15}}) {
        dir.insert(dir.end(), {0x61, static_cast<std::uint8_t>(4 + card.applicationAid.size() + path.size()), 0x4F,
                               static_cast<std::uint8_t>(card.applicationAid.size())});
        dir.insert(dir.end(), card.applicationAid.begin(), card.applicationAid.end());
        dir.insert(dir.end(), {0x51, static_cast<std::uint8_t>(path.size())});
        dir.insert(dir.end(), path.begin(), path.end());
    }
    card.files[0x2F00] = dir;
    card.parentOf[0x2F00] = LibreSCRS::TestSupport::ScriptedSdoCard::kMf;
}

// A document that points at the state table carries it: every document is a
// file of its own, and a pointer into another file names nothing.
TEST(CardMapperDiscover, EveryDocumentThatPointsAtTheStateTableCarriesIt)
{
    auto card = measuredCardWithKeys();
    listTwice(card);
    const auto result = discovered(card, true);

    std::size_t pointing = 0;
    for (const auto& applet : result.detectedApplets) {
        const auto doc = card_mapper::formatAppletDoc(applet);
        EXPECT_EQ(count(doc, kSeeStateTable), count(doc, kStateTable)) << doc;
        pointing += count(doc, kSeeStateTable);
    }
    // Both documents of the PKCS#15 application, each with its own table.
    EXPECT_EQ(pointing, 2u);
    EXPECT_TRUE(result.stateShown);
}

// The state was read and the file walk then finds no PKCS#15 directory to
// map: what was read is still shown, with the first application found.
TEST(CardMapperDiscover, StateReadIsShownWhenNoDirectoryIsMapped)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Mapper Reader (no directory)", measuredCardWithKeys());
    const auto state = card_mapper::readCardState(*rig.session, *host.plugin);
    ASSERT_TRUE(state.read) << state.whyNotRead;
    // The directory files are gone for the walk.
    for (const std::uint16_t fid : {0x5031, 0x5032}) {
        rig.card->files.erase(fid);
        rig.card->parentOf.erase(fid);
    }

    const auto result =
        card_mapper::discoverCard(LibreSCRS::SmartCard::Internal::connectionOf(*rig.session), false, state);

    ASSERT_FALSE(result.detectedApplets.empty());
    const auto first = card_mapper::formatAppletDoc(result.detectedApplets.front());
    EXPECT_FALSE(has(first, "EF.ODF")) << first;
    EXPECT_EQ(count(first, kStateTable), 1u) << first;
    EXPECT_EQ(count(first, kSeeStateTable), 1u) << first;
    EXPECT_TRUE(has(stateTableOf(first), "ref=0x92 (DF 0DF5)")) << first;
    EXPECT_TRUE(result.stateShown);
}

// A scaffold makes a tag constant of every tagged row. Neither table of PINs
// gives it one: a PIN reference is not a tag.
TEST(CardMapperDiscover, ScaffoldMakesNoTagConstantOfAPinReference)
{
    const auto header = card_mapper::generateProtocolHeader("card", discovered(measuredCardWithKeys(), true));

    EXPECT_FALSE(has(header, "kTag_")) << header;
}

TEST(CardMapperDiscover, WithoutTheStatePhaseNothingIsClaimedAboutState)
{
    const auto doc = discoveredDocument(measuredCardWithKeys(), false);

    EXPECT_FALSE(has(doc, kStateTable)) << doc;
    EXPECT_TRUE(has(doc, "not read (no state phase ran)")) << doc;
    EXPECT_TRUE(has(doc, "per directory record")) << doc;
    EXPECT_TRUE(has(lineWith(doc, "ref=0x92"), "| AODF record |")) << doc;
    EXPECT_FALSE(has(doc, "RSA-")) << doc;
    EXPECT_FALSE(has(doc, "retries")) << doc;
    EXPECT_FALSE(has(doc, "state: ")) << doc;
}

} // namespace
