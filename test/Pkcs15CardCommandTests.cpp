// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The commands the pkcs15 plugin sends to a card whose state it reads from
// the card's own objects, when it changes that card. No hardware: the plugin
// as a host loads it, over the scripted card that models the access rules, so
// a command the card would refuse is refused here too.
//
// Changing a PIN, and leaving transport mode, is one sequence on such a card:
// the PIN is presented, then changed by a command that carries the new value
// alone, with no SELECT between the two.
//
// Unblocking a PIN is one sequence too: the unblocking PIN is presented in
// the DF the blocked PIN lives in, then the tries are reset by a command that
// carries the new value or nothing, with no SELECT between the two.
//
// Activating a key is one sequence as well: the key's own object is read and
// must show the key deactivated, the key's PIN is presented, the key object
// is activated under the identifier that was read, and the object is read
// again -- all in the DF the key lives in, with no SELECT on the way. Only a
// key read back as active is a success.
//
// Leaving transport mode and activating the key the PIN protects is one step
// of the holder and two calls, in that order. The second call presents the
// new value itself: the card keeps nothing of what the first was granted.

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
#include "pin_reference.h"
#include "pkcs15_card.h"
#include "pkcs15_parser.h"
#include "pkcs15_types.h"

#include "Pkcs15PluginRig.h"
#include "Pkcs15CardStateRig.h"
#include "ScriptedSdoCard.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::TestSupport::answerInstead;
using LibreSCRS::TestSupport::authenticationKey;
using LibreSCRS::TestSupport::commandsOtherThanReads;
using LibreSCRS::TestSupport::entryOf;
using LibreSCRS::TestSupport::FakeCardRig;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::kActivationCondition;
using LibreSCRS::TestSupport::keyOf;
using LibreSCRS::TestSupport::kSignaturePinId;
using LibreSCRS::TestSupport::kSignaturePinValue;
using LibreSCRS::TestSupport::kTransportValue;
using LibreSCRS::TestSupport::kUnblockingPinId;
using LibreSCRS::TestSupport::kUserPin;
using LibreSCRS::TestSupport::kUserPinId;
using LibreSCRS::TestSupport::LoadedPlugin;
using LibreSCRS::TestSupport::measuredCardWithKeys;
using LibreSCRS::TestSupport::measuredCardWithKeysOutOfTransport;
using LibreSCRS::TestSupport::measuredRig;
using LibreSCRS::TestSupport::measuredShapeBCard;
using LibreSCRS::TestSupport::noSelectBetween;
using LibreSCRS::TestSupport::pinRecordWithProtector;
using LibreSCRS::TestSupport::ScriptedSdoCard;
using LibreSCRS::TestSupport::SdoRig;
using LibreSCRS::TestSupport::signatureKey;

using Bytes = std::vector<std::uint8_t>;
using Log = std::vector<APDUCommand>;
using Secret = LibreSCRS::Secure::String;

constexpr std::uint16_t kMf = 0x3F00;
constexpr std::uint16_t kSignatureDf = 0x0DF5;

// The measured card's PINs: the references its directory names them by, the ids the PIN list publishes them
// under, and the numbers the card holds their objects under.
constexpr std::uint8_t kUserPinRef = 0x86;
constexpr std::uint8_t kSignaturePinRef = 0x92;
constexpr std::uint8_t kUserPinObject = 0x06;
constexpr std::uint8_t kSignatureKeyObject = 0x46;

// The values the card holds, and values to change them to. All made up.
const Secret kUserValue{kUserPin};
const Secret kTransport{kTransportValue};
const Secret kNewValue{"975310"};
const Secret kWrongValue{"112233"};
const Secret kEmpty{};

// The place of the condition for changing a PIN in its rule.
constexpr std::size_t kChangeCondition = 1;

// The measured card with the user PIN's change open to whoever presented that PIN. As measured, the card asks
// for an identifier nothing on it is seen to grant, and refuses the change.
ScriptedSdoCard cardThatLetsTheUserPinChange()
{
    auto card = measuredShapeBCard();
    Bytes rule = card.pin(kUserPinRef).acl;
    rule.at(kChangeCondition) = card.pin(kUserPinRef).authId;
    card.setAcl(kMf, kUserPinObject, rule);
    return card;
}

// The measured card on which only the transport mode of the signature PIN activates the signature key: leaving
// that mode would leave the key with nothing that activates it.
ScriptedSdoCard cardWhoseKeyNeedsTheTransportMode()
{
    constexpr std::size_t activationCondition = 11;
    auto card = measuredShapeBCard();
    const std::uint8_t transportIdentifier = card.pin(kSignaturePinRef).transportAuthId;
    Bytes rule = card.key(kSignatureKeyObject).acl;
    rule.at(activationCondition) = transportIdentifier;
    card.setAcl(kSignatureDf, kSignatureKeyObject, rule);
    // On the measured card an authentication state grants that identifier to the PIN's normal mode as well.
    card.removeAuthState(kSignatureDf, transportIdentifier);
    return card;
}

Bytes bytesOf(std::string_view text)
{
    return {text.begin(), text.end()};
}

Bytes bytesOf(const Secret& secret)
{
    return bytesOf(secret.view());
}

// The three commands, written out here and not taken from the library's builders.
APDUCommand verifyWith(std::uint8_t reference, const Secret& value)
{
    return APDUCommand{0x00, 0x20, 0x00, reference, bytesOf(value), 0, false};
}

APDUCommand changeToNewValueOnly(std::uint8_t reference, const Secret& next)
{
    return APDUCommand{0x00, 0x24, 0x01, reference, bytesOf(next), 0, false};
}

void expectSameCommands(const Log& actual, const Log& expected)
{
    ASSERT_EQ(actual.size(), expected.size());
    for (std::size_t i = 0; i < actual.size(); ++i) {
        const auto& a = actual[i];
        const auto& e = expected[i];
        EXPECT_TRUE(a.cla == e.cla && a.ins == e.ins && a.p1 == e.p1 && a.p2 == e.p2 && a.data == e.data &&
                    a.hasLe == e.hasLe)
            << "command " << i << " differs: instruction " << std::hex << static_cast<unsigned>(a.ins) << ", P1 "
            << static_cast<unsigned>(a.p1) << ", P2 " << static_cast<unsigned>(a.p2) << ", " << std::dec
            << a.data.size() << " bytes of data";
    }
}

// Where the first command with instruction @p ins is in @p log, from @p mark on.
std::optional<std::size_t> firstWith(const Log& log, std::uint8_t ins, std::size_t mark = 0)
{
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (log[i].ins == ins)
            return i;
    }
    return std::nullopt;
}

std::size_t countWith(const Log& log, std::uint8_t ins, std::size_t mark = 0)
{
    return static_cast<std::size_t>(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(),
                                                  [ins](const APDUCommand& c) { return c.ins == ins; }));
}

// The file identifier the last SELECT before the command at @p index named; 0 when that SELECT named none, or
// there is none.
std::uint16_t lastFidSelectedBefore(const Log& log, std::size_t index)
{
    for (std::size_t i = std::min(index, log.size()); i-- > 0;) {
        const auto& cmd = log[i];
        if (cmd.ins != 0xA4)
            continue;
        if (cmd.p1 != 0x00 || cmd.data.size() != 2)
            return 0;
        return static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]);
    }
    return 0;
}

// Whether the application is selected by its name after the command at @p index: how what a PIN granted is
// cleared from the card.
bool applicationSelectedAfter(const Log& log, std::size_t index)
{
    for (std::size_t i = index + 1; i < log.size(); ++i) {
        if (log[i].ins == 0xA4 && log[i].p1 == 0x04)
            return true;
    }
    return false;
}

// The sequence: the PIN presented, then changed to the new value alone, in the DF @p df and with no SELECT
// between the two.
void expectVerifyThenChange(const Log& log, std::size_t mark, std::uint8_t reference, const Secret& current,
                            const Secret& next, std::uint16_t df)
{
    expectSameCommands(commandsOtherThanReads(log, mark),
                       {verifyWith(reference, current), changeToNewValueOnly(reference, next)});
    const auto verify = firstWith(log, 0x20, mark);
    const auto change = firstWith(log, 0x24, mark);
    ASSERT_TRUE(verify.has_value());
    ASSERT_TRUE(change.has_value());
    EXPECT_TRUE(noSelectBetween(log, *verify, *change));
    EXPECT_EQ(lastFidSelectedBefore(log, *verify), df);
}

} // namespace

// ---------------------------------------------------------------------------
// An ordinary change.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangeAfterVerify, ChangeSendsVerifyThenNewValueOnly)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (change)", cardThatLetsTheUserPinChange());

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(result.retriesLeft.has_value());
    expectVerifyThenChange(rig.card->log, 0, kUserPinRef, kUserValue, kNewValue, kMf);
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kNewValue));
    // Nothing the PIN granted stays behind on the card, and the plugin does not leave that to the card: it
    // clears the state after the change.
    EXPECT_TRUE(rig.card->acquired.empty());
    const auto change = firstWith(rig.card->log, 0x24);
    ASSERT_TRUE(change.has_value());
    EXPECT_TRUE(applicationSelectedAfter(rig.card->log, *change));
}

// A card on which every SELECT forgets what was presented still takes the change: nothing is selected between
// the presentation and the command that needs it.
TEST(Pkcs15ChangeAfterVerify, ChangeSurvivesStrictSelect)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardThatLetsTheUserPinChange();
    state.strictSelect = true;
    auto rig = measuredRig("Command Reader (strict select)", state);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kNewValue));
}

// The measured card names, for the user PIN's change, an identifier whose definition it does not show. The
// change stays offered, the sequence is sent, and the card's refusal of the second command is not a verdict on
// the PIN that was just accepted.
TEST(Pkcs15ChangeAfterVerify, UnresolvedConditionStillOffersChange)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (unresolved)");
    ASSERT_EQ(rig.card->pin(kUserPinRef).acl.at(kChangeCondition), 0x13);

    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* user = entryOf(entries, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_TRUE(user->canChange);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());

    const std::size_t mark = rig.card->log.size();
    rig.card->refuseNext(0x24, 0x6982);
    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_FALSE(result.blocked);
    expectVerifyThenChange(rig.card->log, mark, kUserPinRef, kUserValue, kNewValue, kMf);
    EXPECT_EQ(rig.card->pin(kUserPinRef).retriesLeft, 3);
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
}

// A status word that reads like tries left, answered to the change of a PIN the card had just accepted, is not
// a count of that PIN's tries.
TEST(Pkcs15ChangeAfterVerify, RefusedChangeAfterAnAcceptedPinReportsNoTries)
{
    for (const std::uint16_t statusWord : {0x63C2, 0x6983, 0x6985, 0x6A88}) {
        SCOPED_TRACE(statusWord);
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (refused change)", cardThatLetsTheUserPinChange());
        rig.card->refuseNext(0x24, statusWord);

        const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_FALSE(result.blocked);
        EXPECT_EQ(countWith(rig.card->log, 0x24), 1u);
    }
}

// The unblocking code's rule says nobody changes it: the card is not asked to.
TEST(Pkcs15ChangeAfterVerify, ProvenImpossibleChangeIsRefusedBeforeTheCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (never)");
    ASSERT_EQ(rig.card->pin(0x93).acl.at(kChangeCondition), 0xFF);
    const Secret current{LibreSCRS::TestSupport::kPuk};
    const Secret next{"1357924680"};

    const auto result = host.plugin->changePIN(*rig.session, kUnblockingPinId, current, next);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

TEST(Pkcs15ChangeAfterVerify, WrongOldValueReportsTriesAndSendsNoChange)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (wrong value)", cardThatLetsTheUserPinChange());

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kWrongValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, 2);
    EXPECT_FALSE(result.blocked);
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0), {verifyWith(kUserPinRef, kWrongValue)});
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
}

// The last try spent on a wrong value: the PIN is blocked, and no change is sent after it.
TEST(Pkcs15ChangeAfterVerify, LastTryOnAWrongValueReportsThePinBlocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardThatLetsTheUserPinChange();
    state.setRetries(kUserPinRef, 1);
    auto rig = measuredRig("Command Reader (last try)", state);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kWrongValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0), {verifyWith(kUserPinRef, kWrongValue)});
}

// 63C0 says the same as 6983: no tries are left. It is what some cards answer to the wrong value that spends the last.
TEST(Pkcs15ChangeAfterVerify, NoTriesLeftInTheRefusalIsABlockedPin)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (63C0)", cardThatLetsTheUserPinChange());
    rig.card->refuseNext(0x20, 0x63C0);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kWrongValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    EXPECT_EQ(result.retriesLeft, 0);
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0), {verifyWith(kUserPinRef, kWrongValue)});
}

// ---------------------------------------------------------------------------
// Leaving transport mode.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangeAfterVerify, TransportActivationSendsTheSameSequence)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (transport)");

    const auto result = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(result.retriesLeft.has_value());
    // The transport value goes out as it is: it is shorter than the length the directory says the PIN is
    // stored in, and nothing is added to it.
    ASSERT_LT(kTransport.view().size(), 6u);
    expectVerifyThenChange(rig.card->log, 0, kSignaturePinRef, kTransport, kNewValue, kSignatureDf);
    EXPECT_TRUE(rig.card->acquired.empty());
    const auto change = firstWith(rig.card->log, 0x24);
    ASSERT_TRUE(change.has_value());
    EXPECT_TRUE(applicationSelectedAfter(rig.card->log, *change));

    const std::size_t mark = rig.card->log.size();
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->state, PinState::Operational);
    EXPECT_FALSE(sign->activatable);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
}

// Changing a PIN that is in transport mode is the way out of that mode, by either entry point.
TEST(Pkcs15ChangeAfterVerify, ChangePinOnATransportPinIsTheSameCommand)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto changed = measuredRig("Command Reader (change in transport)");
    auto activated = measuredRig("Command Reader (activation in transport)");

    const auto byChange = host.plugin->changePIN(*changed.session, kSignaturePinId, kTransport, kNewValue);
    const auto byActivation =
        host.plugin->activateTransportPin(*activated.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(byChange.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(byActivation.outcome, PINResultOutcome::Ok);
    expectVerifyThenChange(changed.card->log, 0, kSignaturePinRef, kTransport, kNewValue, kSignatureDf);
    expectSameCommands(commandsOtherThanReads(changed.card->log, 0), commandsOtherThanReads(activated.card->log, 0));
    EXPECT_EQ(changed.card->pin(kSignaturePinRef).transportAuthId, 0x00);
}

// Leaving transport mode would take away the one thing that activates the PIN's key: neither entry point does it.
TEST(Pkcs15ChangeAfterVerify, StrandingChangeIsRefused)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto activated = measuredRig("Command Reader (stranding activation)", cardWhoseKeyNeedsTheTransportMode());
    auto changed = measuredRig("Command Reader (stranding change)", cardWhoseKeyNeedsTheTransportMode());
    // The same card with the key active has nothing to lose.
    auto activeKey = cardWhoseKeyNeedsTheTransportMode();
    activeKey.setKeyLcs(0x05);
    auto control = measuredRig("Command Reader (nothing to strand)", activeKey);

    const auto byActivation =
        host.plugin->activateTransportPin(*activated.session, kSignaturePinId, kTransport, kNewValue);
    const auto byChange = host.plugin->changePIN(*changed.session, kSignaturePinId, kTransport, kNewValue);
    const auto onControl = host.plugin->activateTransportPin(*control.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(byActivation.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(activated.card->log, 0).empty());
    EXPECT_EQ(byChange.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(changed.card->log, 0).empty());
    EXPECT_EQ(onControl.outcome, PINResultOutcome::Ok);
}

// ---------------------------------------------------------------------------
// What never reaches the card.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangeAfterVerify, EmptyTransportValueReachesNoCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (empty transport value)");
    const std::size_t mark = rig.card->log.size();

    const auto result = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kEmpty, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_EQ(rig.card->log.size(), mark);
}

TEST(Pkcs15ChangeAfterVerify, EmptyOldPinReachesNoCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (empty old value)", cardThatLetsTheUserPinChange());
    const std::size_t mark = rig.card->log.size();

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kEmpty, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_EQ(rig.card->log.size(), mark);
}

TEST(Pkcs15ChangeAfterVerify, EmptyNewPinReachesNoCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto changed = measuredRig("Command Reader (empty new value)", cardThatLetsTheUserPinChange());
    auto activated = measuredRig("Command Reader (empty new value in transport)");
    const std::size_t changedMark = changed.card->log.size();
    const std::size_t activatedMark = activated.card->log.size();

    const auto byChange = host.plugin->changePIN(*changed.session, kUserPinId, kUserValue, kEmpty);
    const auto byActivation =
        host.plugin->activateTransportPin(*activated.session, kSignaturePinId, kTransport, kEmpty);

    EXPECT_EQ(byChange.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(byChange.retriesLeft.has_value());
    EXPECT_EQ(changed.card->log.size(), changedMark);
    EXPECT_EQ(byActivation.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(byActivation.retriesLeft.has_value());
    EXPECT_EQ(activated.card->log.size(), activatedMark);
}

// The lengths a new value must keep to are the card's own, where it gave them, not the directory's.
TEST(Pkcs15ChangeAfterVerify, NewValueIsCheckedAgainstTheCardsLengths)
{
    const Secret eightCharacters{"97531086"};
    // The measured card: its directory allows ten characters, the card six.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (lengths)", cardThatLetsTheUserPinChange());
        ASSERT_EQ(rig.card->pin(kUserPinRef).maxLength, 6);

        const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, eightCharacters);

        EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    }
    // The same card under a directory that says nothing against eight characters: four to ten, stored in ten.
    // Only the card's own six stands in the way.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        const Bytes inRoot = {0x3F, 0x00};
        const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
        auto state = cardThatLetsTheUserPinChange();
        state.files[0x4408] =
            joined({pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
                    pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, inRoot, {0x03}, {4, 10, 10}),
                    pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, inSignatureDf, {0x03}, {6, 6, 10}),
                    pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, inRoot, {}, {10, 10, 10})});
        auto rig = measuredRig("Command Reader (lengths, wide directory)", state);

        const auto tooLong = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, eightCharacters);

        EXPECT_EQ(tooLong.outcome, PINResultOutcome::InvalidPin);
        EXPECT_FALSE(tooLong.retriesLeft.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());

        // A value of the card's length goes out as it is, with nothing added up to the stored length.
        const std::size_t mark = rig.card->log.size();
        const auto fitting = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

        EXPECT_EQ(fitting.outcome, PINResultOutcome::Ok);
        expectVerifyThenChange(rig.card->log, mark, kUserPinRef, kUserValue, kNewValue, kMf);
    }
}

// ---------------------------------------------------------------------------
// A PIN whose object was not read.
// ---------------------------------------------------------------------------

// The card does not show the PIN's object. The listing keeps the change the family offers, and the call fails
// with nothing presented: which commands this PIN takes, and how its value is written, only its own object
// says, and a card that did not answer this time has not said that the PIN cannot change.
TEST(Pkcs15ChangeAfterVerify, UnreadPinIsNotPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredShapeBCard();
    state.closeObject(kMf, kUserPinObject);
    auto rig = measuredRig("Command Reader (closed object)", state);
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* entry = entryOf(entries, kUserPinId);
    ASSERT_NE(entry, nullptr);
    ASSERT_TRUE(entry->canChange);
    const std::size_t mark = rig.card->log.size();

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(countWith(rig.card->log, 0x20), 0u);
    EXPECT_EQ(countWith(rig.card->log, 0x24), 0u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    // The card was asked again by the call itself: it decides on a fresh read.
    EXPECT_GT(countWith(rig.card->log, 0xCB, mark), 0u);
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
    EXPECT_EQ(rig.card->pin(kUserPinRef).retriesLeft, 3);
}

// The same for a PIN of which the card shows the control part and not the usage part: its mode is in the part
// that was not read.
TEST(Pkcs15ChangeAfterVerify, PinReadInPartIsNotPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (no usage part)", cardThatLetsTheUserPinChange());
    answerInstead(rig, [](const APDUCommand& cmd) -> std::optional<LibreSCRS::SmartCard::Internal::APDUResponse> {
        const auto& q = cmd.data;
        if (cmd.ins == 0xCB && q.size() == 11 && q[6] == kUserPinObject && q[8] == 0x7F && q[9] == 0x41)
            return LibreSCRS::SmartCard::Internal::APDUResponse{{}, 0x69, 0x82};
        return std::nullopt;
    });

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
}

// Leaving transport mode is the same call on the same record. The directory says the signature PIN has no value
// of the holder's yet, so the family's offer stands while the card does not show the PIN's object -- and the
// transport value is not presented.
TEST(Pkcs15ChangeAfterVerify, UnreadTransportPinIsNotPresented)
{
    constexpr std::uint8_t signaturePinObject = 0x12;
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    auto state = measuredShapeBCard();
    // As measured, but for the signature PIN's flags: local, and not initialised.
    state.files[0x4408] =
        joined({pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
                pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, inRoot, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x40, inSignatureDf, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, inRoot, {}, {10, 10, 10})});
    state.closeObject(kSignatureDf, signaturePinObject);
    auto rig = measuredRig("Command Reader (closed transport object)", state);
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* entry = entryOf(entries, kSignaturePinId);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->state, PinState::Transport);
    ASSERT_TRUE(entry->activatable);

    const auto result = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_EQ(countWith(rig.card->log, 0x20), 0u);
    EXPECT_EQ(countWith(rig.card->log, 0x24), 0u);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
}

// ---------------------------------------------------------------------------
// Failures inside the sequence.
// ---------------------------------------------------------------------------

// A card that does not know the reference is not asked again under another one: the PIN's object was read
// under this one, and its value goes to no object that was not named.
TEST(Pkcs15ChangeAfterVerify, ReferenceNotFoundInTheSequenceIsNotRetriedUnderAnotherReference)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (reference not found)", cardThatLetsTheUserPinChange());
    rig.card->refuseNext(0x20, 0x6A88);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0), {verifyWith(kUserPinRef, kUserValue)});
    EXPECT_EQ(countWith(rig.card->log, 0x20), 1u);
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
}

// The connection breaks on the command after the PIN was accepted: the call fails, and the application is
// selected again so that what the PIN had granted does not stay behind on the card.
TEST(Pkcs15ChangeAfterVerify, DropBetweenVerifyAndChangeClearsTheSecurityState)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (drop)", cardThatLetsTheUserPinChange());
    rig.card->dropAfter(0x20);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    const auto& log = rig.card->log;
    const auto verify = firstWith(log, 0x20);
    ASSERT_TRUE(verify.has_value());
    // The command that got no answer was sent, directly after the presentation.
    const auto change = firstWith(log, 0x24);
    ASSERT_TRUE(change.has_value());
    EXPECT_EQ(*change, *verify + 1);
    // After it, the application is selected by its name.
    EXPECT_TRUE(applicationSelectedAfter(log, *change));
    EXPECT_TRUE(rig.card->acquired.empty());
    EXPECT_EQ(rig.card->pin(kUserPinRef).value, bytesOf(kUserValue));
}

// The card accepts the PIN and refuses the change: the call ends in a failure without an exception, and what
// the accepted PIN granted is cleared all the same.
TEST(Pkcs15ChangeAfterVerify, NothingStaysGrantedAfterTheSequence)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Command Reader (refused, then cleared)");
    rig.card->refuseNext(0x24, 0x6982);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    ASSERT_EQ(result.outcome, PINResultOutcome::PluginError);
    ASSERT_EQ(countWith(rig.card->log, 0x20), 1u);
    EXPECT_TRUE(rig.card->acquired.empty());
}

// ---------------------------------------------------------------------------
// The entry points decide on the record the PIN list publishes.
// ---------------------------------------------------------------------------

TEST(Pkcs15ChangeAfterVerify, EntryFollowsTheListing)
{
    // changePIN, offered: the sequence starts.
    {
        SCOPED_TRACE("change, offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (listing: change offered)", cardThatLetsTheUserPinChange());
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kUserPinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_TRUE(entry->canChange);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

        EXPECT_NE(result.outcome, PINResultOutcome::Unsupported);
        expectVerifyThenChange(rig.card->log, mark, kUserPinRef, kUserValue, kNewValue, kMf);
    }
    // changePIN, not offered: nothing is sent.
    {
        SCOPED_TRACE("change, not offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (listing: change not offered)");
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kUnblockingPinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_FALSE(entry->canChange);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->changePIN(*rig.session, kUnblockingPinId, Secret{LibreSCRS::TestSupport::kPuk},
                                                   Secret{"1357924680"});

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
    }
    // activateTransportPin, offered: the sequence starts.
    {
        SCOPED_TRACE("activation, offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (listing: activation offered)");
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kSignaturePinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_TRUE(entry->activatable);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);

        EXPECT_NE(result.outcome, PINResultOutcome::Unsupported);
        expectVerifyThenChange(rig.card->log, mark, kSignaturePinRef, kTransport, kNewValue, kSignatureDf);
    }
    // activateTransportPin, not offered: a PIN that is not in transport mode is not presented.
    {
        SCOPED_TRACE("activation, not offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Command Reader (listing: activation not offered)", cardThatLetsTheUserPinChange());
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kUserPinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_FALSE(entry->activatable);
        ASSERT_TRUE(entry->canChange);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->activateTransportPin(*rig.session, kUserPinId, kUserValue, kNewValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
    }
}

// A PIN whose object is not active is not in the PIN list, and no entry point changes it.
TEST(Pkcs15ChangeAfterVerify, PinThatIsNotListedIsNotChanged)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = measuredShapeBCard();
    state.setPinLcs(kSignaturePinRef, 0x04);
    auto rig = measuredRig("Command Reader (inactive)", state);
    const auto entries = host.plugin->getPINList(*rig.session);
    ASSERT_EQ(entryOf(entries, kSignaturePinId), nullptr);
    const std::size_t mark = rig.card->log.size();

    const auto byChange = host.plugin->changePIN(*rig.session, kSignaturePinId, kTransport, kNewValue);
    const auto byActivation = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(byChange.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(byActivation.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
}

// ---------------------------------------------------------------------------
// The card layer on its own: what the plugin never lets reach it.
// ---------------------------------------------------------------------------

namespace {

// A PKCS15Card's channel over the scripted card.
struct CardLayerRig
{
    ScriptedSdoCard card = measuredShapeBCard();
    LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection conn;
    LibreSCRS::SecureChannel::PlainChannel channel{conn, LibreSCRS::SmartCard::AppletAid{}};

    CardLayerRig()
    {
        conn.setResponder([this](const APDUCommand& cmd) { return card(cmd); });
    }
    CardLayerRig(const CardLayerRig&) = delete;
    CardLayerRig& operator=(const CardLayerRig&) = delete;
};

pkcs15::PinInfo userPinRecord()
{
    pkcs15::PinInfo pin;
    pin.pinReference = kUserPinRef;
    pin.initialized = true;
    return pin;
}

} // namespace

// A VERIFY without a value would ask for the PIN's state, and present nothing.
TEST(Pkcs15ChangeAfterVerify, CardLayerSendsNothingForAnEmptyValue)
{
    CardLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    EXPECT_THROW(card.changeAfterVerify(userPinRecord(), {}, "", kNewValue.view()), std::invalid_argument);
    EXPECT_THROW(card.changeAfterVerify(userPinRecord(), {}, kUserValue.view(), ""), std::invalid_argument);

    EXPECT_TRUE(rig.card.log.empty());
}

// The PIN is presented in the DF its object lives in, or not at all.
TEST(Pkcs15ChangeAfterVerify, CardLayerPresentsNothingWhereTheDfDoesNotSelect)
{
    CardLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    const Bytes noSuchDf = {0x12, 0x34};

    const auto result = card.changeAfterVerify(userPinRecord(), noSuchDf, kUserValue.view(), kNewValue.view());

    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
    EXPECT_TRUE(commandsOtherThanReads(rig.card.log, 0).empty());
    EXPECT_EQ(rig.card.pin(kUserPinRef).retriesLeft, 3);
}

// ---------------------------------------------------------------------------
// Padding: the PIN's directory record declares it, and is followed.
// ---------------------------------------------------------------------------

namespace {

// The user PIN's record as a directory that declares padding would give it: stored in eight, filled with FF.
pkcs15::PinInfo paddedUserPinRecord()
{
    auto pin = userPinRecord();
    pin.needsPadding = true;
    pin.storedLength = 8;
    pin.hasPadChar = true;
    pin.padChar = 0xFF;
    return pin;
}

Bytes paddedToEight(const Secret& value)
{
    Bytes out = bytesOf(value);
    out.resize(8, 0xFF);
    return out;
}

} // namespace

// The measured card's directory, as it was captured, sets the flag on none of its PINs: its values go out as
// given, the transport value included.
TEST(Pkcs15ChangeAfterVerify, MeasuredDirectoryDeclaresNoPadding)
{
    const auto card = measuredShapeBCard();
    const auto pins = pkcs15::parseAODF(card.files.at(0x4408));

    ASSERT_EQ(pins.size(), 4u);
    for (const auto& pin : pins) {
        EXPECT_FALSE(pin.needsPadding) << pin.label;
        EXPECT_FALSE(pin.hasPadChar) << pin.label;
    }
}

TEST(Pkcs15ChangeAfterVerify, DeclaredPaddingIsAppliedToBothValues)
{
    CardLayerRig rig;
    // A card that holds its values the way such a directory says: filled up to eight.
    auto& held = rig.card.pin(kUserPinRef);
    held.value = paddedToEight(kUserValue);
    held.minLength = held.maxLength = 8;
    Bytes rule = held.acl;
    rule.at(kChangeCondition) = held.authId;
    held.acl = rule;
    pkcs15::PKCS15Card card(rig.channel);

    const auto result = card.changeAfterVerify(paddedUserPinRecord(), {}, kUserValue.view(), kNewValue.view());

    EXPECT_TRUE(result.success);
    const auto sent = commandsOtherThanReads(rig.card.log, 0);
    ASSERT_EQ(sent.size(), 2u);
    EXPECT_EQ(sent[0].ins, 0x20);
    EXPECT_EQ(sent[0].data, paddedToEight(kUserValue));
    EXPECT_EQ(sent[1].ins, 0x24);
    EXPECT_EQ(sent[1].p1, 0x01);
    EXPECT_EQ(sent[1].data, paddedToEight(kNewValue));
    EXPECT_EQ(rig.card.pin(kUserPinRef).value, paddedToEight(kNewValue));
}

// A record that asks for padding and does not say with what, or up to where, is not completed by a guess.
TEST(Pkcs15ChangeAfterVerify, DeclaredPaddingWithoutItsParametersSendsNothing)
{
    auto noCharacter = paddedUserPinRecord();
    noCharacter.hasPadChar = false;
    auto noLength = paddedUserPinRecord();
    noLength.storedLength = 0;
    auto tooShort = paddedUserPinRecord();
    tooShort.storedLength = 4; // shorter than the value: nothing is cut either

    for (const auto& record : {noCharacter, noLength, tooShort}) {
        CardLayerRig rig;
        pkcs15::PKCS15Card card(rig.channel);

        EXPECT_THROW(card.changeAfterVerify(record, {}, kUserValue.view(), kNewValue.view()), std::invalid_argument);

        EXPECT_TRUE(rig.card.log.empty());
    }
}

// The same through the plugin: the directory sets the flag on the user PIN and carries no pad character. The
// call fails, the PIN is not presented, and the state clear that follows a broken sequence is not sent either.
TEST(Pkcs15ChangeAfterVerify, UndescribedPaddingIsRefusedBeforeThePinIsPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    auto state = cardThatLetsTheUserPinChange();
    // The user PIN's flags with needs-padding added: 08 | 04.
    state.files[0x4408] =
        joined({pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
                pinRecordWithProtector("User PIN", 0x06, 0x86, 0x0C, inRoot, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, inSignatureDf, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, inRoot, {}, {10, 10, 10})});
    auto rig = measuredRig("Command Reader (undescribed padding)", state);

    const auto result = host.plugin->changePIN(*rig.session, kUserPinId, kUserValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUserPinRef).retriesLeft, 3);
    // The last command is a read of the card's state, not a SELECT of the application after a failure.
    ASSERT_FALSE(rig.card->log.empty());
    EXPECT_FALSE(rig.card->log.back().ins == 0xA4 && rig.card->log.back().p1 == 0x04);
}

// ---------------------------------------------------------------------------
// Unblocking: the unblocking PIN is presented where the blocked PIN lives,
// then the tries are reset.
// ---------------------------------------------------------------------------

namespace {

using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::UnblockStyle;

constexpr std::uint8_t kUnblockingPinRef = 0x93;
// The reference the unblocking code goes out under while the signature DF is current: it lives in the root, and
// from another DF the card reaches it only under the global reference, bit 8 clear.
constexpr std::uint8_t kUnblockingPinFromTheSignatureDf = 0x13;
constexpr std::uint8_t kSignaturePinObject = 0x12;
// The place of the condition for resetting a PIN's tries in its rule.
constexpr std::size_t kUnblockCondition = 2;

// The unblocking code the card holds, and one it does not. Made up, as every value here.
const Secret kUnblockingValue{LibreSCRS::TestSupport::kPuk};
const Secret kWrongUnblockingValue{"1029384756"};

// The two forms of the reset, written out here and not taken from the library's builders.
APDUCommand resetWithoutData(std::uint8_t reference)
{
    return APDUCommand{0x00, 0x2C, 0x03, reference, {}, 0, false};
}

APDUCommand resetToNewValue(std::uint8_t reference, const Secret& next)
{
    return APDUCommand{0x00, 0x2C, 0x02, reference, bytesOf(next), 0, false};
}

// The measured card with the signature PIN out of tries.
ScriptedSdoCard cardWithTheSignaturePinBlocked()
{
    auto card = measuredShapeBCard();
    card.blockPin(kSignaturePinRef);
    return card;
}

// The same card on which what unblocks the signature PIN may change it as well. As measured, the unblocking
// code resets the tries and nothing more.
ScriptedSdoCard cardWhoseUnblockingCodeAlsoChanges()
{
    auto card = cardWithTheSignaturePinBlocked();
    Bytes rule = card.pin(kSignaturePinRef).acl;
    rule.at(kChangeCondition) = rule.at(kUnblockCondition);
    card.setAcl(kSignatureDf, kSignaturePinObject, rule);
    return card;
}

// The sequence: the unblocking code presented in the DF of the PIN it unblocks, under the reference that reaches it
// from there, then @p reset, with no SELECT between the two.
void expectVerifyThenReset(const Log& log, std::size_t mark, const Secret& unblockingValue, const APDUCommand& reset)
{
    expectSameCommands(commandsOtherThanReads(log, mark),
                       {verifyWith(kUnblockingPinFromTheSignatureDf, unblockingValue), reset});
    const auto verify = firstWith(log, 0x20, mark);
    const auto sent = firstWith(log, 0x2C, mark);
    ASSERT_TRUE(verify.has_value());
    ASSERT_TRUE(sent.has_value());
    EXPECT_TRUE(noSelectBetween(log, *verify, *sent));
    // The DF of the PIN that is unblocked, not the one the unblocking code lives in.
    EXPECT_EQ(lastFidSelectedBefore(log, *verify), kSignatureDf);
}

// The measured card's directory with the record of the unblocking code naming @p pukPath as its DF.
Bytes directoryWithThePukIn(const Bytes& pukPath)
{
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    return joined({pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
                   pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, inRoot, {0x03}, {6, 6, 10}),
                   pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, inSignatureDf, {0x03}, {6, 6, 10}),
                   pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, pukPath, {}, {10, 10, 10})});
}

// The measured card's directory with the flags of two of its records as given.
Bytes directoryWithFlags(std::uint8_t signaturePinFlags, std::uint8_t unblockingPinFlags)
{
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    return joined(
        {pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
         pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, inRoot, {0x03}, {6, 6, 10}),
         pinRecordWithProtector("Signature PIN", 0x22, 0x92, signaturePinFlags, inSignatureDf, {0x03}, {6, 6, 10}),
         pinRecordWithProtector("Global PUK", 0x03, 0x93, unblockingPinFlags, inRoot, {}, {10, 10, 10})});
}

} // namespace

TEST(Pkcs15UnblockAfterVerify, ResetOnlySendsVerifyOfThePukThenResetWithoutData)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (reset)", cardWithTheSignaturePinBlocked());
    ASSERT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_FALSE(result.blocked);
    const auto& log = rig.card->log;
    expectVerifyThenReset(log, 0, kUnblockingValue, resetWithoutData(kSignaturePinRef));
    // The unblocking code was presented once: one of its uses is spent.
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 29);
    // The tries are back, one reset is used up (not measured: the fake's count for a reset that gives tries
    // back), and the PIN is where it was: in transport mode, with its value.
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).unblocksLeft, 19);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).transportAuthId, 0x2C);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).value, bytesOf(kTransport));
    // What the unblocking code granted does not stay behind: the application is selected after the reset.
    const auto reset = firstWith(log, 0x2C);
    ASSERT_TRUE(reset.has_value());
    EXPECT_TRUE(applicationSelectedAfter(log, *reset));
    EXPECT_TRUE(rig.card->acquired.empty());

    const std::size_t mark = log.size();
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_EQ(sign->state, PinState::Transport);
    EXPECT_EQ(sign->retriesLeft, 3);
    EXPECT_EQ(sign->unblocksLeft, 19) << "the fake's count, not measured";
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
}

// The card grants the unblocking code the reset and not the change: a request that carries a new value is not
// one this PIN has, and nothing is presented for it.
TEST(Pkcs15UnblockAfterVerify, ResetOnlyRefusesANewPin)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (reset, new value)", cardWithTheSignaturePinBlocked());

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kNewValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).retriesLeft, 5);
}

// A PIN other than the one the list names as unblocking this PIN is not presented in its place.
TEST(Pkcs15UnblockAfterVerify, PinThatDoesNotUnblockIsNotPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (another PIN)", cardWithTheSignaturePinBlocked());

    const auto result = host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUserPinId, kUserValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// The tries a wrong unblocking code leaves are the unblocking code's, not those of the PIN it would unblock.
TEST(Pkcs15UnblockAfterVerify, WrongPukReportsThePuksTries)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (wrong code)", cardWithTheSignaturePinBlocked());
    ASSERT_EQ(rig.card->pin(kUnblockingPinRef).retriesLeft, 5);
    ASSERT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 0);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kWrongUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, 4);
    EXPECT_FALSE(result.blocked);
    // No reset follows a code the card did not accept.
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0),
                       {verifyWith(kUnblockingPinFromTheSignatureDf, kWrongUnblockingValue)});
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).retriesLeft, 4);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 0);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).unblocksLeft, 20);
}

// The last try of the unblocking code spent on a wrong value: it is blocked, and that is what is reported.
TEST(Pkcs15UnblockAfterVerify, ExhaustedPukIsBlocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.setRetries(kUnblockingPinRef, 1);
    auto rig = measuredRig("Unblock Reader (last try of the code)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kWrongUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    expectSameCommands(commandsOtherThanReads(rig.card->log, 0),
                       {verifyWith(kUnblockingPinFromTheSignatureDf, kWrongUnblockingValue)});

    // From then on the list offers no unblock, and the code is not presented again.
    const std::size_t mark = rig.card->log.size();
    const auto entries = host.plugin->getPINList(*rig.session);
    const auto* sign = entryOf(entries, kSignaturePinId);
    ASSERT_NE(sign, nullptr);
    EXPECT_FALSE(sign->unblockable);
    const auto again =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);
    EXPECT_EQ(again.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
}

TEST(Pkcs15UnblockAfterVerify, NoTriesLeftInTheRefusalIsABlockedCode)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (63C0)", cardWithTheSignaturePinBlocked());
    rig.card->refuseNext(0x20, 0x63C0);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kWrongUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    EXPECT_EQ(result.retriesLeft, 0);
}

// A status word that reads like tries left, answered to the reset after the card accepted the unblocking code,
// is not a count of anybody's tries.
TEST(Pkcs15UnblockAfterVerify, RefusalAfterAcceptedPukIsNotAPinVerdict)
{
    for (const std::uint16_t statusWord : {0x63C2, 0x6983, 0x6982, 0x6985}) {
        SCOPED_TRACE(statusWord);
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (refused reset)", cardWithTheSignaturePinBlocked());
        rig.card->refuseNext(0x2C, statusWord);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_FALSE(result.blocked);
        const auto& log = rig.card->log;
        expectVerifyThenReset(log, 0, kUnblockingValue, resetWithoutData(kSignaturePinRef));
        EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 0);
        // What the accepted code granted is cleared all the same.
        const auto reset = firstWith(log, 0x2C);
        ASSERT_TRUE(reset.has_value());
        EXPECT_TRUE(applicationSelectedAfter(log, *reset));
        EXPECT_TRUE(rig.card->acquired.empty());
    }
}

// The card takes a reset without data at one P1 only, so the P1 the plugin sent is the one that reached it.
TEST(Pkcs15UnblockAfterVerify, P1ThatReachesTheCardIsTheRowsP1)
{
    // The card on its own, with the unblocking code presented by hand in the signature DF: the same command
    // at any other P1 is refused, and resets nothing.
    for (const std::uint8_t otherP1 : {std::uint8_t{0x00}, std::uint8_t{0x01}, std::uint8_t{0x02}}) {
        SCOPED_TRACE(static_cast<unsigned>(otherP1));
        auto card = cardWithTheSignaturePinBlocked();
        ASSERT_TRUE(card(APDUCommand{0x00, 0xA4, 0x00, 0x00, {0x3F, 0x00}, 0, false}).isSuccess());
        ASSERT_TRUE(card(APDUCommand{0x00, 0xA4, 0x00, 0x00, {0x0D, 0xF5}, 0, false}).isSuccess());
        ASSERT_TRUE(card(verifyWith(kUnblockingPinFromTheSignatureDf, kUnblockingValue)).isSuccess());
        auto reset = resetWithoutData(kSignaturePinRef);
        reset.p1 = otherP1;

        EXPECT_FALSE(card(reset).isSuccess());
        EXPECT_EQ(card.pin(kSignaturePinRef).retriesLeft, 0);
    }

    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (P1)", cardWithTheSignaturePinBlocked());

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    const auto reset = firstWith(rig.card->log, 0x2C);
    ASSERT_TRUE(reset.has_value());
    EXPECT_EQ(rig.card->log[*reset].p1, 0x03);
    EXPECT_EQ(rig.card->log[*reset].p2, kSignaturePinRef);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
}

// A card that does not know a reference says nothing about a PIN, and is not asked under another reference.
TEST(Pkcs15UnblockAfterVerify, UnknownReferenceIsNotAPinVerdict)
{
    // On the presentation of the unblocking code: no reset follows.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (code not found)", cardWithTheSignaturePinBlocked());
        rig.card->refuseNext(0x20, 0x6A88);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_FALSE(result.blocked);
        expectSameCommands(commandsOtherThanReads(rig.card->log, 0),
                           {verifyWith(kUnblockingPinFromTheSignatureDf, kUnblockingValue)});
    }
    // On the reset: one command, not repeated.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (PIN not found)", cardWithTheSignaturePinBlocked());
        rig.card->refuseNext(0x2C, 0x6A88);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_FALSE(result.blocked);
        EXPECT_EQ(countWith(rig.card->log, 0x2C), 1u);
        EXPECT_EQ(countWith(rig.card->log, 0x20), 1u);
    }
}

// Where what unblocks the PIN may change it too, the holder chooses: a new value goes out alone in the reset,
// and without one the reset is the same command the reset-only PIN gets.
TEST(Pkcs15UnblockAfterVerify, UnblockAndChangeWithNewValue)
{
    // With a new value.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (new value)", cardWhoseUnblockingCodeAlsoChanges());
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* sign = entryOf(entries, kSignaturePinId);
        ASSERT_NE(sign, nullptr);
        ASSERT_EQ(sign->unblockStyle, UnblockStyle::UnblockAndChange);
        const std::size_t mark = rig.card->log.size();

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kNewValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_FALSE(result.retriesLeft.has_value());
        expectVerifyThenReset(rig.card->log, mark, kUnblockingValue, resetToNewValue(kSignaturePinRef, kNewValue));
        EXPECT_EQ(rig.card->pin(kSignaturePinRef).value, bytesOf(kNewValue));
        EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
        EXPECT_TRUE(rig.card->acquired.empty());
    }
    // Without one.
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (no new value)", cardWhoseUnblockingCodeAlsoChanges());

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        expectVerifyThenReset(rig.card->log, 0, kUnblockingValue, resetWithoutData(kSignaturePinRef));
        EXPECT_EQ(rig.card->pin(kSignaturePinRef).value, bytesOf(kTransport));
        EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
    }
}

// A new value outside the lengths the card gives the PIN is refused before the unblocking code is presented.
TEST(Pkcs15UnblockAfterVerify, NewValueIsCheckedAgainstTheCardsLengths)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (lengths)", cardWhoseUnblockingCodeAlsoChanges());
    ASSERT_EQ(rig.card->pin(kSignaturePinRef).maxLength, 6);
    const Secret eightCharacters{"97531086"}; // the directory allows ten, the card six

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, eightCharacters);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).retriesLeft, 5);
}

// The unblocking code is the issuer's, so only what the card can store under its record bounds it: a longer
// value is not that code, and is not presented to spend a try of it.
TEST(Pkcs15UnblockAfterVerify, CodeLongerThanTheCardStoresIsNotPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (long code)", cardWithTheSignaturePinBlocked());
    const Secret elevenCharacters{"86420975310"}; // the directory stores the code in ten

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, elevenCharacters, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).retriesLeft, 5);
}

TEST(Pkcs15UnblockAfterVerify, EmptyPukReachesNoCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (empty code)", cardWithTheSignaturePinBlocked());
    const std::size_t mark = rig.card->log.size();

    const auto result = host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kEmpty, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_EQ(rig.card->log.size(), mark);
}

// The measured card names, for resetting the user PIN, an identifier whose definition it does not show; its
// directory names the unblocking code. The holder unblocks it and may set a new value.
TEST(Pkcs15UnblockAfterVerify, UndefinedConditionTakesThePinTheDirectoryNames)
{
    for (const Secret* next : {&kNewValue, &kEmpty}) {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = measuredShapeBCard();
        state.defineTheUserPinConditionUnseen();
        state.blockPin(kUserPinRef);
        auto rig = measuredRig(next->empty() ? "Unblock Reader (user PIN)" : "Unblock Reader (user PIN, new)", state);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kUserPinId, kUnblockingPinId, kUnblockingValue, *next);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(rig.card->pin(kUserPinRef).retriesLeft, 3);
        EXPECT_EQ(rig.card->pin(kUserPinRef).value, next->empty() ? bytesOf(kUserValue) : bytesOf(kNewValue));
        EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 29);
    }
}

// A definition the card shows and this reading does not understand is the card's word: the directory is not
// asked instead, and nothing is presented to try.
TEST(Pkcs15UnblockAfterVerify, UnresolvedConditionIsUnsupported)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    constexpr std::uint8_t noOr = 0xF3;
    state.object(kSignatureDf, state.pin(kSignaturePinRef).acl.at(kUnblockCondition)).operation = noOr;
    auto rig = measuredRig("Unblock Reader (unresolved)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
}

// An unblocking code with no uses left cannot be presented: it is not.
TEST(Pkcs15UnblockAfterVerify, ExhaustedPukUsesIsUnsupported)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.exhaustPukUses();
    auto rig = measuredRig("Unblock Reader (no uses left)", state);
    ASSERT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 0);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

// A PIN the card resets no more: the unblocking code would be spent for nothing, and is not presented.
TEST(Pkcs15UnblockAfterVerify, NoResetsLeftIsUnsupported)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.exhaustUnblocks(kSignaturePinRef);
    auto rig = measuredRig("Unblock Reader (no resets left)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
}

// A blocked PIN whose object the card does not show this time: who unblocks it only that object says, so the
// unblocking code is not presented.
TEST(Pkcs15UnblockAfterVerify, UnreadPinIsNotUnblocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.closeObject(kSignatureDf, kSignaturePinObject);
    auto rig = measuredRig("Unblock Reader (closed object)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
}

// An unblocking code whose own object the card does not show, whole or in its usage part: whether it can be
// presented, and how its value is written, is not known, and it is not presented.
TEST(Pkcs15UnblockAfterVerify, UnreadUnblockingCodeIsNotPresented)
{
    constexpr std::uint8_t unblockingPinObject = 0x13;
    {
        SCOPED_TRACE("object not shown");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = cardWithTheSignaturePinBlocked();
        state.closeObject(kMf, unblockingPinObject);
        auto rig = measuredRig("Unblock Reader (closed code object)", state);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
        EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
    }
    {
        SCOPED_TRACE("usage part not shown");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (code without usage part)", cardWithTheSignaturePinBlocked());
        answerInstead(rig, [](const APDUCommand& cmd) -> std::optional<LibreSCRS::SmartCard::Internal::APDUResponse> {
            const auto& q = cmd.data;
            if (cmd.ins == 0xCB && q.size() == 11 && q[6] == unblockingPinObject && q[8] == 0x7F && q[9] == 0x41)
                return LibreSCRS::SmartCard::Internal::APDUResponse{{}, 0x69, 0x82};
            return std::nullopt;
        });

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
        EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
    }
}

// A card on which every SELECT forgets what was presented still takes the reset: nothing is selected between
// the presentation and the command that needs it.
TEST(Pkcs15UnblockAfterVerify, StrictSelectStillSucceeds)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.strictSelect = true;
    auto rig = measuredRig("Unblock Reader (strict select)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
}

// The connection breaks on the command after the unblocking code was accepted: the call fails, and the
// application is selected again so that what the code had granted does not stay behind on the card.
TEST(Pkcs15UnblockAfterVerify, DropBetweenVerifyAndResetClearsTheSecurityState)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Unblock Reader (drop)", cardWithTheSignaturePinBlocked());
    rig.card->dropAfter(0x20);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    const auto& log = rig.card->log;
    const auto verify = firstWith(log, 0x20);
    ASSERT_TRUE(verify.has_value());
    // The command that got no answer was sent, directly after the presentation.
    const auto reset = firstWith(log, 0x2C);
    ASSERT_TRUE(reset.has_value());
    EXPECT_EQ(*reset, *verify + 1);
    // After it, the application is selected by its name.
    EXPECT_TRUE(applicationSelectedAfter(log, *reset));
    EXPECT_TRUE(rig.card->acquired.empty());
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 0);
}

// The entry point decides on the record the PIN list publishes: where the list offers the unblock the sequence
// starts, and where it does not the unblocking code is not presented.
TEST(Pkcs15UnblockAfterVerify, EntryFollowsTheListing)
{
    {
        SCOPED_TRACE("offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Unblock Reader (listing: offered)", cardWithTheSignaturePinBlocked());
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kSignaturePinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_EQ(entry->state, PinState::Blocked);
        ASSERT_TRUE(entry->unblockable);
        ASSERT_EQ(entry->unblockedBy, kUnblockingPinId);
        ASSERT_EQ(entry->recovery, PinRecovery::HolderViaPuk);
        const std::size_t mark = rig.card->log.size();

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, *entry->unblockedBy, kUnblockingValue, kEmpty);

        EXPECT_NE(result.outcome, PINResultOutcome::Unsupported);
        expectVerifyThenReset(rig.card->log, mark, kUnblockingValue, resetWithoutData(kSignaturePinRef));
    }

    struct NotOffered
    {
        const char* why;
        void (*make)(ScriptedSdoCard&);
    };
    const NotOffered cases[] = {
        {"the unblocking code has no uses left", [](ScriptedSdoCard& card) { card.exhaustPukUses(); }},
        {"the PIN has no resets left", [](ScriptedSdoCard& card) { card.exhaustUnblocks(kSignaturePinRef); }},
        {"what resets the PIN is defined in a way that is not understood",
         [](ScriptedSdoCard& card) {
             card.object(kSignatureDf, card.pin(kSignaturePinRef).acl.at(kUnblockCondition)).operation = 0xF3;
         }},
    };
    for (const auto& notOffered : cases) {
        SCOPED_TRACE(notOffered.why);
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = cardWithTheSignaturePinBlocked();
        notOffered.make(state);
        auto rig = measuredRig(std::string("Unblock Reader (listing: ") + notOffered.why + ")", state);
        const auto entries = host.plugin->getPINList(*rig.session);
        const auto* entry = entryOf(entries, kSignaturePinId);
        ASSERT_NE(entry, nullptr);
        ASSERT_FALSE(entry->unblockable);
        ASSERT_FALSE(entry->unblockedBy.has_value());
        const std::size_t mark = rig.card->log.size();

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_FALSE(result.retriesLeft.has_value());
        // Reads only: no presentation of the unblocking code among them.
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
    }
}

// A PIN whose object is not active is not in the PIN list, and is not unblocked.
TEST(Pkcs15UnblockAfterVerify, PinThatIsNotListedIsNotUnblocked)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.setPinLcs(kSignaturePinRef, 0x04);
    auto rig = measuredRig("Unblock Reader (inactive)", state);
    const auto entries = host.plugin->getPINList(*rig.session);
    ASSERT_EQ(entryOf(entries, kSignaturePinId), nullptr);
    const std::size_t mark = rig.card->log.size();

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
}

// ---------------------------------------------------------------------------
// Each value goes out the way the record of the PIN it belongs to declares.
// ---------------------------------------------------------------------------

namespace {

pkcs15::PinInfo signaturePinRecord()
{
    pkcs15::PinInfo pin;
    pin.pinReference = kSignaturePinRef;
    pin.initialized = true;
    return pin;
}

pkcs15::PinInfo unblockingPinRecord()
{
    pkcs15::PinInfo pin;
    pin.pinReference = kUnblockingPinRef;
    pin.initialized = true;
    return pin;
}

const Bytes kInSignatureDf = {0x0D, 0xF5};
// The root, where the unblocking code lives: no DF below it.
const Bytes kInRoot = {};

Bytes paddedTo(std::size_t length, const Secret& value, std::uint8_t with)
{
    Bytes out = bytesOf(value);
    out.resize(length, with);
    return out;
}

} // namespace

// The unblocking code is a PIN with a record of its own: it is filled up as that record says, and the record of
// the PIN it unblocks says nothing about it. The new value follows the record of the PIN it becomes.
TEST(Pkcs15UnblockAfterVerify, PukIsEncodedUnderItsOwnRecord)
{
    // The unblocking code's record declares padding, stored in twelve and filled with 00; the target's none.
    {
        CardLayerRig rig;
        rig.card.blockPin(kSignaturePinRef);
        rig.card.pin(kUnblockingPinRef).value = paddedTo(12, kUnblockingValue, 0x00);
        auto unblocking = unblockingPinRecord();
        unblocking.needsPadding = true;
        unblocking.storedLength = 12;
        unblocking.hasPadChar = true;
        unblocking.padChar = 0x00;
        pkcs15::PKCS15Card card(rig.channel);

        const auto result = card.unblockAfterVerify(signaturePinRecord(), kInSignatureDf, unblocking, kInRoot,
                                                    kUnblockingValue.view(), "", 0x03);

        EXPECT_TRUE(result.success);
        expectSameCommands(commandsOtherThanReads(rig.card.log, 0),
                           {APDUCommand{0x00, 0x20, 0x00, kUnblockingPinFromTheSignatureDf,
                                        paddedTo(12, kUnblockingValue, 0x00), 0, false},
                            resetWithoutData(kSignaturePinRef)});
        EXPECT_EQ(rig.card.pin(kSignaturePinRef).retriesLeft, 3);
    }
    // The target's record declares padding, stored in eight and filled with FF; the unblocking code's none. The
    // code goes out as given, the new value filled up.
    {
        CardLayerRig rig;
        rig.card.blockPin(kSignaturePinRef);
        auto& held = rig.card.pin(kSignaturePinRef);
        held.minLength = held.maxLength = 8;
        held.acl.at(kChangeCondition) = held.acl.at(kUnblockCondition);
        auto target = signaturePinRecord();
        target.needsPadding = true;
        target.storedLength = 8;
        target.hasPadChar = true;
        target.padChar = 0xFF;
        pkcs15::PKCS15Card card(rig.channel);

        const auto result = card.unblockAfterVerify(target, kInSignatureDf, unblockingPinRecord(), kInRoot,
                                                    kUnblockingValue.view(), kNewValue.view(), 0x02);

        EXPECT_TRUE(result.success);
        expectSameCommands(commandsOtherThanReads(rig.card.log, 0),
                           {verifyWith(kUnblockingPinFromTheSignatureDf, kUnblockingValue),
                            APDUCommand{0x00, 0x2C, 0x02, kSignaturePinRef, paddedTo(8, kNewValue, 0xFF), 0, false}});
        EXPECT_EQ(rig.card.pin(kSignaturePinRef).value, paddedTo(8, kNewValue, 0xFF));
    }
}

// Through the plugin: a directory that sets needs-padding on the unblocking code and carries no pad character.
// The call fails with the code not presented, and no state clear is sent after it. The same flag on the PIN
// that is unblocked does not stand in the way of a reset that carries no value of that PIN.
TEST(Pkcs15UnblockAfterVerify, UndescribedPaddingIsRefusedBeforeTheCodeIsPresented)
{
    // Flags as measured, with needs-padding (04) added to one record.
    constexpr std::uint8_t signaturePinFlags = 0x48, unblockingPinFlags = 0x99;
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = cardWithTheSignaturePinBlocked();
        state.files[0x4408] = directoryWithFlags(signaturePinFlags, unblockingPinFlags | 0x04);
        auto rig = measuredRig("Unblock Reader (undescribed padding of the code)", state);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
        EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);
        // The last command is a read of the card's state, not a SELECT of the application after a failure.
        ASSERT_FALSE(rig.card->log.empty());
        EXPECT_FALSE(rig.card->log.back().ins == 0xA4 && rig.card->log.back().p1 == 0x04);
    }
    {
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto state = cardWithTheSignaturePinBlocked();
        state.files[0x4408] = directoryWithFlags(signaturePinFlags | 0x04, unblockingPinFlags);
        auto rig = measuredRig("Unblock Reader (undescribed padding of the PIN)", state);

        const auto result =
            host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        expectVerifyThenReset(rig.card->log, 0, kUnblockingValue, resetWithoutData(kSignaturePinRef));
    }
}

// ---------------------------------------------------------------------------
// The card layer on its own: what the plugin never lets reach it.
// ---------------------------------------------------------------------------

// A VERIFY without a value would ask for the unblocking code's state, and present nothing.
// The reference a PIN goes out under from the DF that is current: its own in its own DF, the global one (bit 8
// clear) for a PIN of the root, and none for a PIN of any other DF.
TEST(Pkcs15PresentedReference, OwnInItsDfGlobalFromBelowTheRootNoneOtherwise)
{
    using LibreSCRS::pkcs15::presentedReference;
    EXPECT_EQ(presentedReference(0x92, true, false), std::optional<std::uint8_t>{0x92});
    EXPECT_EQ(presentedReference(0x93, true, true), std::optional<std::uint8_t>{0x93});
    EXPECT_EQ(presentedReference(0x93, false, true), std::optional<std::uint8_t>{0x13});
    EXPECT_EQ(presentedReference(0x13, false, true), std::optional<std::uint8_t>{0x13});
    EXPECT_EQ(presentedReference(0x93, false, false), std::nullopt);
    EXPECT_EQ(presentedReference(0x80, false, true), std::nullopt);
}

// The same rule by the DFs both plugins write: the PIN's own DF current, the
// root's PIN from below it, and a PIN of a third DF -- neither the root nor
// the current one -- which no reference reaches.
TEST(Pkcs15PresentedReference, ByTheDfsTheObjectAndTheCurrentOne)
{
    using LibreSCRS::pkcs15::presentedReference;
    const Bytes root{}, signature{0x0D, 0xF5}, application{0x50, 0x15};
    EXPECT_EQ(presentedReference(0x92, signature, signature), std::optional<std::uint8_t>{0x92});
    EXPECT_EQ(presentedReference(0x93, root, root), std::optional<std::uint8_t>{0x93});
    EXPECT_EQ(presentedReference(0x93, root, signature), std::optional<std::uint8_t>{0x13});
    EXPECT_EQ(presentedReference(0x93, application, signature), std::nullopt);
    EXPECT_EQ(presentedReference(0x92, signature, application), std::nullopt);
}

// An unblocking code whose record places it in a DF that is neither the root nor the DF of the PIN cannot be
// reached from the DF of the PIN: it is not presented, and nothing is spent.
TEST(Pkcs15UnblockAfterVerify, ACodeNoReferenceReachesIsNotPresented)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto state = cardWithTheSignaturePinBlocked();
    state.files[0x4408] = directoryWithThePukIn({0x3F, 0x00, 0x50, 0x15});
    auto rig = measuredRig("Unblock Reader (code in another DF)", state);

    const auto result =
        host.plugin->unblockPIN(*rig.session, kSignaturePinId, kUnblockingPinId, kUnblockingValue, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(countWith(rig.card->log, 0x20), 0u);
    EXPECT_EQ(countWith(rig.card->log, 0x2C), 0u);
    EXPECT_EQ(rig.card->pin(kUnblockingPinRef).usesLeft, 30);

    // The card layer on its own refuses it before anything is sent.
    CardLayerRig layer;
    pkcs15::PKCS15Card card(layer.channel);
    EXPECT_THROW(card.unblockAfterVerify(signaturePinRecord(), kInSignatureDf, unblockingPinRecord(), Bytes{0x50, 0x15},
                                         kUnblockingValue.view(), "", 0x03),
                 std::invalid_argument);
    EXPECT_TRUE(layer.card.log.empty());
}

TEST(Pkcs15UnblockAfterVerify, CardLayerSendsNothingForAnEmptyCode)
{
    CardLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    EXPECT_THROW(
        card.unblockAfterVerify(signaturePinRecord(), kInSignatureDf, unblockingPinRecord(), kInRoot, "", "", 0x03),
        std::invalid_argument);

    EXPECT_TRUE(rig.card.log.empty());
}

// The unblocking code is presented in the DF the PIN it unblocks lives in, or not at all.
TEST(Pkcs15UnblockAfterVerify, CardLayerPresentsNothingWhereTheDfDoesNotSelect)
{
    CardLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    const Bytes noSuchDf = {0x12, 0x34};

    const auto result = card.unblockAfterVerify(signaturePinRecord(), noSuchDf, unblockingPinRecord(), kInRoot,
                                                kUnblockingValue.view(), "", 0x03);

    EXPECT_FALSE(result.success);
    EXPECT_EQ(result.retriesLeft, -1);
    EXPECT_FALSE(result.blocked);
    EXPECT_TRUE(commandsOtherThanReads(rig.card.log, 0).empty());
    EXPECT_EQ(rig.card.pin(kUnblockingPinRef).usesLeft, 30);
}

// ===========================================================================
// Activating a key.
// ===========================================================================

namespace {

using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::underSecureMessaging;

// The life cycle of a key object: still being initialised, deactivated, active.
constexpr std::uint8_t kInitializing = 0x03, kDeactivated = 0x04, kActive = 0x05;

// Values that are not the signature PIN's. Made up.
const Secret kWrongSignaturePinValue{"908172"};
const Secret kShortValue{"1357"};

ScriptedSdoCard cardWithAnActiveKey()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.setKeyLcs(kActive);
    return card;
}

ScriptedSdoCard cardWithAKeyStillInitializing()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.setKeyLcs(kInitializing);
    return card;
}

ScriptedSdoCard cardWithADeactivatedKeyAndStrictSelect()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.strictSelect = true;
    return card;
}

// The card does not show the signature PIN's object.
ScriptedSdoCard cardWithADeactivatedKeyAndAnUnreadPin()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.closeObject(kSignatureDf, kSignaturePinObject);
    return card;
}

ScriptedSdoCard cardWithADeactivatedKeyAndABlockedPin()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.blockPin(kSignaturePinRef);
    return card;
}

// The key's activation asks for the user PIN, which is not the PIN the key's directory record names.
ScriptedSdoCard cardWhoseKeyAnotherPinActivates()
{
    auto card = measuredCardWithKeysOutOfTransport();
    Bytes rule = card.key(kSignatureKeyObject).acl;
    rule.at(kActivationCondition) = card.pin(kUserPinRef).authId;
    card.setAcl(kSignatureDf, kSignatureKeyObject, rule);
    return card;
}

// The directory sets needs-padding on the signature PIN (48 | 04) and carries no pad character.
ScriptedSdoCard cardWhoseSignaturePinDeclaresUndescribedPadding()
{
    auto card = measuredCardWithKeysOutOfTransport();
    card.files[0x4408] = directoryWithFlags(0x4C, 0x99);
    return card;
}

// The command, written out here and not taken from the library's builder.
APDUCommand expectedActivateObject(std::uint8_t first, std::uint8_t second)
{
    return APDUCommand{0x80, 0x44, 0x00, 0x07, {first, second}, 0, false};
}

// Whether @p cmd asks for the control part of the object numbered @p orf.
bool asksForObject(const APDUCommand& cmd, std::uint8_t orf)
{
    return cmd.ins == 0xCB && cmd.data == Bytes{0x4D, 0x08, 0x70, 0x06, 0xBF, 0x80, orf, 0x02, 0x62, 0x80};
}

// Where in @p log, from @p mark on, the signature key's own object is asked for while the signature DF is
// current.
std::vector<std::size_t> signatureKeyQueries(const Log& log, std::size_t mark = 0)
{
    std::vector<std::size_t> at;
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (asksForObject(log[i], kSignatureKeyObject) && lastFidSelectedBefore(log, i) == kSignatureDf)
            at.push_back(i);
    }
    return at;
}

// The first byte of the identifier the card of `showAnIdentifierOfItsOwn` gives its signature key.
constexpr std::uint8_t kOwnIdentifierHigh = 0x52;

// The card shows the signature key's object under an identifier whose first byte is not the 00 every other
// object carries, and activates the key under that identifier alone. The second byte stays the object's number:
// an answer that names another number is not the object asked for, and is not read at all.
void showAnIdentifierOfItsOwn(SdoRig& rig, CardPlugin&)
{
    answerInstead(rig, [card = rig.card.get()](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (asksForObject(cmd, kSignatureKeyObject)) {
            auto answer = (*card)(cmd);
            card->log.pop_back(); // the caller logs the command
            const Bytes asShown = {0x83, 0x02, 0x00, kSignatureKeyObject};
            const auto at = std::search(answer.data.begin(), answer.data.end(), asShown.begin(), asShown.end());
            if (at != answer.data.end())
                *(at + 2) = kOwnIdentifierHigh;
            return answer;
        }
        if (cmd.ins == 0x44) {
            if (cmd.cla != 0x80 || cmd.data != Bytes{kOwnIdentifierHigh, kSignatureKeyObject})
                return APDUResponse{{}, 0x6A, 0x82};
            card->setKeyLcs(kActive);
            return APDUResponse{{}, 0x90, 0x00};
        }
        return std::nullopt;
    });
}

void acceptTheCommandAndChangeNothing(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x44, 0x9000);
}

void answerConditionsNotSatisfied(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x44, 0x6985);
}

void answerNoSuchObject(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x44, 0x6A82);
}

void answerWithWhatReadsLikeTries(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x44, 0x63C2);
}

void knowNoSuchPin(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x20, 0x6A88);
}

void refuseThePinWithoutACount(SdoRig& rig, CardPlugin&)
{
    rig.card->refuseNext(0x20, 0x6300);
}

void stopAnsweringAfterThePin(SdoRig& rig, CardPlugin&)
{
    rig.card->dropAfter(0x20);
}

void putUnderSecureMessaging(SdoRig& rig, CardPlugin& plugin)
{
    rig = underSecureMessaging(std::move(rig), plugin);
}

// One call of activateSigningKey for the signature key: the card it meets, the value it is given, and what the
// test arranges on the rig before the call.
struct ActivationScenario
{
    const char* name;
    ScriptedSdoCard (*card)();
    const Secret* pin;
    void (*arrange)(SdoRig&, CardPlugin&);
};

// Every scenario of this suite. A test runs its own by name; NoFileActivationCommandIsEverSent runs them all.
constexpr ActivationScenario kActivationScenarios[] = {
    {"deactivated key", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, nullptr},
    {"identifier of its own", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, showAnIdentifierOfItsOwn},
    {"accepted, nothing changed", measuredCardWithKeysOutOfTransport, &kSignaturePinValue,
     acceptTheCommandAndChangeNothing},
    {"conditions not satisfied", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, answerConditionsNotSatisfied},
    {"no such object", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, answerNoSuchObject},
    {"reads like tries", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, answerWithWhatReadsLikeTries},
    {"active key", cardWithAnActiveKey, &kSignaturePinValue, nullptr},
    {"initializing key", cardWithAKeyStillInitializing, &kSignaturePinValue, nullptr},
    {"transport PIN", measuredCardWithKeys, &kTransport, nullptr},
    {"blocked PIN", cardWithADeactivatedKeyAndABlockedPin, &kSignaturePinValue, nullptr},
    {"unread PIN", cardWithADeactivatedKeyAndAnUnreadPin, &kSignaturePinValue, nullptr},
    {"wrong PIN", measuredCardWithKeysOutOfTransport, &kWrongSignaturePinValue, nullptr},
    {"wrong PIN, no count", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, refuseThePinWithoutACount},
    {"short PIN", measuredCardWithKeysOutOfTransport, &kShortValue, nullptr},
    {"unknown PIN reference", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, knowNoSuchPin},
    {"strict select", cardWithADeactivatedKeyAndStrictSelect, &kSignaturePinValue, nullptr},
    {"drop after the PIN", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, stopAnsweringAfterThePin},
    {"secure messaging", measuredCardWithKeysOutOfTransport, &kSignaturePinValue, putUnderSecureMessaging},
    {"another PIN activates", cardWhoseKeyAnotherPinActivates, &kSignaturePinValue, nullptr},
    {"undescribed padding", cardWhoseSignaturePinDeclaresUndescribedPadding, &kSignaturePinValue, nullptr},
};

struct ActivationRun
{
    std::unique_ptr<LoadedPlugin> host = std::make_unique<LoadedPlugin>();
    SdoRig rig;
    PINResult result;

    [[nodiscard]] const Log& log() const
    {
        return rig.card->log;
    }
    [[nodiscard]] ScriptedSdoCard& card() const
    {
        return *rig.card;
    }
    [[nodiscard]] std::vector<KeyData> readKeys() const
    {
        return host->plugin->readKeys(*rig.session);
    }
};

// Runs the scenario called @p name. @p reader keeps the reader names of two runs of one scenario apart.
ActivationRun activation(std::string_view name, const std::string& reader = "own test")
{
    const auto scenario =
        std::ranges::find_if(kActivationScenarios, [&](const ActivationScenario& s) { return s.name == name; });
    ActivationRun run;
    if (scenario == std::end(kActivationScenarios) || run.host->plugin == nullptr) {
        ADD_FAILURE() << "no scenario \"" << name << "\", or the plugin did not load";
        return run;
    }
    run.rig = measuredRig("Key Activation Reader (" + std::string{name} + ", " + reader + ")", scenario->card());
    if (scenario->arrange != nullptr)
        scenario->arrange(run.rig, *run.host->plugin);
    run.result = run.host->plugin->activateSigningKey(*run.rig.session, signatureKey().id, *scenario->pin);
    return run;
}

} // namespace

TEST(Pkcs15KeyObjectActivation, ActivationSendsTheObjectCommandWithTheIdentifierReadFromTheCard)
{
    const auto run = activation("deactivated key");
    ASSERT_NE(run.rig.card, nullptr);
    const auto& log = run.log();

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    expectSameCommands(commandsOtherThanReads(log, 0),
                       {verifyWith(kSignaturePinRef, kSignaturePinValue), expectedActivateObject(0x00, 0x46)});
    const auto verify = firstWith(log, 0x20);
    const auto command = firstWith(log, 0x44);
    ASSERT_TRUE(verify.has_value());
    ASSERT_TRUE(command.has_value());
    EXPECT_TRUE(noSelectBetween(log, *verify, *command));
    EXPECT_EQ(lastFidSelectedBefore(log, *verify), kSignatureDf);

    // The key's own object is asked for in the DF the key lives in: before the PIN is presented, in the same
    // selection of that DF, and again after the command, still in it.
    const auto queries = signatureKeyQueries(log);
    const auto before = std::ranges::find_if(queries, [&](std::size_t at) { return at + 1 == *verify; });
    const auto after = std::ranges::find_if(queries, [&](std::size_t at) { return at == *command + 1; });
    ASSERT_NE(before, queries.end()) << "the PIN was presented without the key being read right before it";
    ASSERT_NE(after, queries.end()) << "the key was not read back right after the command";
    EXPECT_TRUE(noSelectBetween(log, *before, *after));

    // What the PIN granted does not stay behind: the application is selected again.
    EXPECT_TRUE(applicationSelectedAfter(log, *command));
    EXPECT_TRUE(run.card().acquired.empty());
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kActive);

    // The same session sees the key active.
    const std::size_t mark = log.size();
    const auto keys = run.readKeys();
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_FALSE(key->activationPending);
    EXPECT_FALSE(key->activatable);
    EXPECT_TRUE(commandsOtherThanReads(log, mark).empty());
}

// The identifier in the command is the one the key's object carries, as it was read. Put together from the
// key reference it would be 00 46 here, and the card would not know it.
TEST(Pkcs15KeyObjectActivation, IdentifierComesFromTheCardNotFromTheReference)
{
    const auto run = activation("identifier of its own");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Ok);
    expectSameCommands(commandsOtherThanReads(run.log(), 0), {verifyWith(kSignaturePinRef, kSignaturePinValue),
                                                              expectedActivateObject(kOwnIdentifierHigh, 0x46)});
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kActive);
}

// The card takes the command and the key stays as it was: only a key read back as active is a success.
TEST(Pkcs15KeyObjectActivation, AcceptedCommandWithoutStateChangeIsAFailure)
{
    const auto run = activation("accepted, nothing changed");
    ASSERT_NE(run.rig.card, nullptr);
    const auto& log = run.log();

    EXPECT_EQ(run.result.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_FALSE(run.result.blocked);
    expectSameCommands(commandsOtherThanReads(log, 0),
                       {verifyWith(kSignaturePinRef, kSignaturePinValue), expectedActivateObject(0x00, 0x46)});
    const auto command = firstWith(log, 0x44);
    ASSERT_TRUE(command.has_value());
    // The key was read back, and that reading decided.
    ASSERT_LT(*command + 1, log.size());
    EXPECT_TRUE(asksForObject(log[*command + 1], kSignatureKeyObject));
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kDeactivated);
    EXPECT_TRUE(run.card().acquired.empty());

    const auto keys = run.readKeys();
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    EXPECT_TRUE(key->activationPending);
}

// "Conditions of use not satisfied" is a refusal like any other: it does not say the key is active.
TEST(Pkcs15KeyObjectActivation, ConditionsNotSatisfiedIsAFailure)
{
    const auto run = activation("conditions not satisfied");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_EQ(countWith(run.log(), 0x44), 1u);
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kDeactivated);
    EXPECT_TRUE(run.card().acquired.empty());
}

TEST(Pkcs15KeyObjectActivation, UnknownObjectIsAFailure)
{
    const auto run = activation("no such object");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_FALSE(run.result.blocked);
    EXPECT_EQ(countWith(run.log(), 0x44), 1u);
}

// The card accepted the PIN, so nothing it answers to the command is a verdict on the PIN -- also not a status
// that reads like a count of tries.
TEST(Pkcs15KeyObjectActivation, RefusalAfterAnAcceptedPinIsNotAPinVerdict)
{
    const auto run = activation("reads like tries");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_FALSE(run.result.blocked);
    EXPECT_EQ(run.card().pin(kSignaturePinRef).retriesLeft, 3);
}

// A PIN refused without a count of tries was still refused: the failure is not one of the key's activation.
TEST(Pkcs15KeyObjectActivation, PinRefusedWithoutACountIsNotAnAcceptedPin)
{
    const auto run = activation("wrong PIN, no count");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_FALSE(run.result.blocked);
    expectSameCommands(commandsOtherThanReads(run.log(), 0), {verifyWith(kSignaturePinRef, kSignaturePinValue)});
}

// A key that is active needs nothing: its PIN is not presented.
TEST(Pkcs15KeyObjectActivation, AlreadyActiveKeyIsRefusedBeforeThePin)
{
    const auto run = activation("active key");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
}

// The card would activate an object that is still being initialised without asking for any right. Such a key
// gets no command at all.
TEST(Pkcs15KeyObjectActivation, InitializingKeyIsNeverTouched)
{
    const auto run = activation("initializing key");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_FALSE(run.card().touchedInitializingObject);
    EXPECT_EQ(countWith(run.log(), 0x44), 0u);
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kInitializing);
}

// A PIN in transport mode would be accepted and grant what does not activate the key: it is not presented.
TEST(Pkcs15KeyObjectActivation, TransportPinIsRefusedBeforeTheCard)
{
    const auto run = activation("transport PIN");
    ASSERT_NE(run.rig.card, nullptr);

    // The listing offers the key: whether its PIN may activate it does not depend on the PIN's mode.
    const auto keys = run.readKeys();
    const auto* key = keyOf(keys, signatureKey().id);
    ASSERT_NE(key, nullptr);
    ASSERT_TRUE(key->activatable);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
    EXPECT_EQ(run.card().pin(kSignaturePinRef).retriesLeft, 3);
}

TEST(Pkcs15KeyObjectActivation, BlockedPinIsRefusedBeforeTheCard)
{
    const auto run = activation("blocked PIN");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
}

// A PIN whose object the card does not show has nothing that says it may be presented: it is not.
TEST(Pkcs15KeyObjectActivation, UnreadPinIsRefusedBeforeTheCard)
{
    const auto run = activation("unread PIN");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
    EXPECT_EQ(run.card().pin(kSignaturePinRef).retriesLeft, 3);
}

TEST(Pkcs15KeyObjectActivation, WrongPinReportsTries)
{
    const auto run = activation("wrong PIN");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::InvalidPin);
    ASSERT_TRUE(run.result.retriesLeft.has_value());
    EXPECT_EQ(*run.result.retriesLeft, 2);
    EXPECT_FALSE(run.result.blocked);
    expectSameCommands(commandsOtherThanReads(run.log(), 0), {verifyWith(kSignaturePinRef, kWrongSignaturePinValue)});
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kDeactivated);
}

// A value the PIN cannot be is not presented: no try is spent on it.
TEST(Pkcs15KeyObjectActivation, PinOfAnImpossibleLengthIsNotPresented)
{
    const auto run = activation("short PIN");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
    EXPECT_EQ(run.card().pin(kSignaturePinRef).retriesLeft, 3);
}

// The card does not know the PIN's reference: that is no verdict on the PIN and no failed activation, the PIN
// is not tried under another reference, and the key gets no command.
TEST(Pkcs15KeyObjectActivation, UnknownPinReferenceIsNotAPinVerdict)
{
    const auto run = activation("unknown PIN reference");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_EQ(countWith(run.log(), 0x20), 1u);
    EXPECT_EQ(countWith(run.log(), 0x44), 0u);
}

// A card on which every SELECT forgets what was presented still activates the key: nothing is selected between
// the presentation and the command that needs it.
TEST(Pkcs15KeyObjectActivation, StrictSelectStillSucceeds)
{
    const auto run = activation("strict select");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kActive);
}

// The connection breaks on the command after the PIN was accepted: the call fails, and the application is
// selected again so that what the PIN had granted does not stay behind on the card.
TEST(Pkcs15KeyObjectActivation, DropAfterVerifyPropagates)
{
    const auto run = activation("drop after the PIN");
    ASSERT_NE(run.rig.card, nullptr);
    const auto& log = run.log();

    EXPECT_EQ(run.result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    const auto verify = firstWith(log, 0x20);
    ASSERT_TRUE(verify.has_value());
    // The command that got no answer was sent, directly after the presentation.
    const auto command = firstWith(log, 0x44);
    ASSERT_TRUE(command.has_value());
    EXPECT_EQ(*command, *verify + 1);
    // After it, the application is selected by its name.
    EXPECT_TRUE(applicationSelectedAfter(log, *command));
    EXPECT_TRUE(run.card().acquired.empty());
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kDeactivated);
}

// Under secure messaging the card's objects are not read, so no key is known to be deactivated, and the
// command of the key object's own class is never sent.
TEST(Pkcs15KeyObjectActivation, UnderSecureMessagingActivationIsUnsupported)
{
    const auto run = activation("secure messaging");
    ASSERT_NE(run.rig.card, nullptr);

    EXPECT_EQ(run.result.outcome, PINResultOutcome::Unsupported);
    EXPECT_TRUE(std::ranges::none_of(run.log(), [](const APDUCommand& c) { return c.cla == 0x80; }));
    EXPECT_TRUE(commandsOtherThanReads(run.log(), 0).empty());
    EXPECT_EQ(run.card().key(kSignatureKeyObject).lifeCycle, kDeactivated);
}

// The PIN's directory record declares a padding it does not describe: the call fails, the PIN is not presented,
// and the state clear that follows a broken sequence is not sent either.
TEST(Pkcs15KeyObjectActivation, UndescribedPaddingIsRefusedBeforeThePinIsPresented)
{
    const auto run = activation("undescribed padding");
    ASSERT_NE(run.rig.card, nullptr);
    const auto& log = run.log();

    EXPECT_EQ(run.result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(run.result.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(log, 0).empty());
    EXPECT_EQ(run.card().pin(kSignaturePinRef).retriesLeft, 3);
    ASSERT_FALSE(log.empty());
    EXPECT_FALSE(log.back().ins == 0xA4 && log.back().p1 == 0x04);
}

// With the class byte of the ordinary commands the same instruction is meant for files: the card accepts it
// and no object changes. No call of this suite sends it.
TEST(Pkcs15KeyObjectActivation, NoFileActivationCommandIsEverSent)
{
    std::size_t objectCommands = 0;
    for (const auto& scenario : kActivationScenarios) {
        SCOPED_TRACE(scenario.name);
        const auto run = activation(scenario.name, "every scenario");
        ASSERT_NE(run.rig.card, nullptr);
        for (const auto& cmd : run.log()) {
            if (cmd.ins != 0x44)
                continue;
            EXPECT_EQ(cmd.cla, 0x80);
            ++objectCommands;
        }
    }
    // The scenarios do reach the command: the loop above looked at something.
    EXPECT_GE(objectCommands, 7u);
}

// The entry point decides on the record readKeys publishes: a key published as activatable reaches the
// sequence, and for one that is not the PIN is not presented.
TEST(Pkcs15KeyObjectActivation, EntryFollowsTheListing)
{
    {
        SCOPED_TRACE("offered");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Key Activation Reader (listing: offered)", measuredCardWithKeysOutOfTransport());
        const auto keys = host.plugin->readKeys(*rig.session);
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        ASSERT_TRUE(key->activationPending);
        ASSERT_TRUE(key->activatable);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kSignaturePinValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        expectSameCommands(commandsOtherThanReads(rig.card->log, mark),
                           {verifyWith(kSignaturePinRef, kSignaturePinValue), expectedActivateObject(0x00, 0x46)});
    }
    {
        SCOPED_TRACE("not offered: another PIN activates the key");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig = measuredRig("Key Activation Reader (listing: not offered)", cardWhoseKeyAnotherPinActivates());
        const auto keys = host.plugin->readKeys(*rig.session);
        const auto* key = keyOf(keys, signatureKey().id);
        ASSERT_NE(key, nullptr);
        ASSERT_TRUE(key->activationPending);
        ASSERT_FALSE(key->activatable);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kSignaturePinValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
    }
    {
        SCOPED_TRACE("not offered: a key that carries no life cycle");
        LoadedPlugin host;
        ASSERT_NE(host.plugin, nullptr);
        auto rig =
            measuredRig("Key Activation Reader (listing: nothing pending)", measuredCardWithKeysOutOfTransport());
        const auto keys = host.plugin->readKeys(*rig.session);
        const auto* key = keyOf(keys, authenticationKey().id);
        ASSERT_NE(key, nullptr);
        ASSERT_FALSE(key->activatable);
        const std::size_t mark = rig.card->log.size();

        const auto result = host.plugin->activateSigningKey(*rig.session, authenticationKey().id, kUserValue);

        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty());
    }
}

// A key the card does not have is not activated, and no PIN is presented for it.
TEST(Pkcs15KeyObjectActivation, KeyTheCardDoesNotHaveIsNotActivated)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Key Activation Reader (no such key)", measuredCardWithKeysOutOfTransport());
    KeyId noSuchKey = signatureKey().id;
    noSuchKey.bytes[0] ^= 0xFF;

    const auto result = host.plugin->activateSigningKey(*rig.session, noSuchKey, kSignaturePinValue);

    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, 0).empty());
}

TEST(Pkcs15KeyObjectActivation, EmptyPinReachesNoCard)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Key Activation Reader (empty PIN)", measuredCardWithKeysOutOfTransport());

    const auto result = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kEmpty);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_TRUE(rig.card->log.empty());
}

// ---------------------------------------------------------------------------
// The card layer on its own: what the plugin never lets reach it.
// ---------------------------------------------------------------------------

namespace {

// A card-layer rig over the card a key is activated on, with the signature key in the life cycle @p lifeCycle.
struct KeyLayerRig : CardLayerRig
{
    explicit KeyLayerRig(std::optional<std::uint8_t> lifeCycle = kDeactivated)
    {
        card = measuredCardWithKeysOutOfTransport();
        card.setKeyLcs(lifeCycle);
    }
};

} // namespace

// A VERIFY without a value would ask for the PIN's state, and present nothing.
TEST(Pkcs15KeyObjectActivation, CardLayerSendsNothingForAnEmptyValue)
{
    KeyLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);

    EXPECT_THROW((void)card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(), ""),
                 std::invalid_argument);

    EXPECT_TRUE(rig.card.log.empty());
}

// The sequence reads the key itself, in the DF it selected, and goes on only for a key it reads as deactivated:
// active, still being initialised, without a life cycle, or not a key at all, it presents nothing.
TEST(Pkcs15KeyObjectActivation, CardLayerPresentsNothingForAKeyItDoesNotReadAsDeactivated)
{
    for (const std::optional<std::uint8_t> lifeCycle :
         {std::optional<std::uint8_t>{kActive}, std::optional<std::uint8_t>{kInitializing},
          std::optional<std::uint8_t>{0x0F}, std::optional<std::uint8_t>{}}) {
        SCOPED_TRACE(lifeCycle ? static_cast<int>(*lifeCycle) : -1);
        KeyLayerRig rig{lifeCycle};
        pkcs15::PKCS15Card card(rig.channel);

        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());

        EXPECT_FALSE(result.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card.log, 0).empty());
        EXPECT_FALSE(rig.card.touchedInitializingObject);
    }
    {
        SCOPED_TRACE("the number of a PIN object");
        KeyLayerRig rig;
        pkcs15::PKCS15Card card(rig.channel);

        const auto result = card.activateKeyObject(kSignaturePinObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());

        EXPECT_FALSE(result.has_value());
        EXPECT_TRUE(commandsOtherThanReads(rig.card.log, 0).empty());
    }
    {
        SCOPED_TRACE("a reference that names no object");
        KeyLayerRig rig;
        pkcs15::PKCS15Card card(rig.channel);

        const auto result =
            card.activateKeyObject(0xC6, kInSignatureDf, signaturePinRecord(), kSignaturePinValue.view());

        EXPECT_FALSE(result.has_value());
        EXPECT_TRUE(rig.card.log.empty());
    }
}

// The PIN is presented in the DF the key lives in, or not at all.
TEST(Pkcs15KeyObjectActivation, CardLayerPresentsNothingWhereTheDfDoesNotSelect)
{
    KeyLayerRig rig;
    pkcs15::PKCS15Card card(rig.channel);
    const Bytes noSuchDf = {0x12, 0x34};

    const auto result =
        card.activateKeyObject(kSignatureKeyObject, noSuchDf, signaturePinRecord(), kSignaturePinValue.view());

    EXPECT_FALSE(result.has_value());
    EXPECT_TRUE(commandsOtherThanReads(rig.card.log, 0).empty());
}

// What the card layer answers, case by case: nothing where the PIN was neither accepted nor refused; the card's
// verdict on a refused PIN; after an accepted PIN, success exactly for a key read back as active.
TEST(Pkcs15KeyObjectActivation, CardLayerTellsAnAcceptedPinFromOneThatWasNot)
{
    {
        SCOPED_TRACE("activated");
        KeyLayerRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());
        ASSERT_TRUE(result.has_value());
        EXPECT_TRUE(result->success);
        EXPECT_EQ(result->retriesLeft, -1);
        // Nothing is selected from the first reading of the key to the last.
        const auto queries = signatureKeyQueries(rig.card.log);
        ASSERT_EQ(queries.size(), 2u);
        EXPECT_TRUE(noSelectBetween(rig.card.log, queries.front(), queries.back()));
    }
    {
        SCOPED_TRACE("refused PIN");
        KeyLayerRig rig;
        pkcs15::PKCS15Card card(rig.channel);
        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kWrongSignaturePinValue.view());
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->success);
        EXPECT_EQ(result->retriesLeft, 2);
        EXPECT_EQ(countWith(rig.card.log, 0x44), 0u);
    }
    for (const std::uint16_t statusWord : {0x6A88, 0x6300}) {
        SCOPED_TRACE(statusWord);
        KeyLayerRig rig;
        rig.card.refuseNext(0x20, statusWord);
        pkcs15::PKCS15Card card(rig.channel);
        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());
        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(countWith(rig.card.log, 0x44), 0u);
    }
    {
        SCOPED_TRACE("command refused");
        KeyLayerRig rig;
        rig.card.refuseNext(0x44, 0x6982);
        pkcs15::PKCS15Card card(rig.channel);
        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->success);
        EXPECT_EQ(result->retriesLeft, -1);
        EXPECT_FALSE(result->blocked);
    }
    {
        SCOPED_TRACE("command accepted, key unchanged");
        KeyLayerRig rig;
        rig.card.refuseNext(0x44, 0x9000);
        pkcs15::PKCS15Card card(rig.channel);
        const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, signaturePinRecord(),
                                                   kSignaturePinValue.view());
        ASSERT_TRUE(result.has_value());
        EXPECT_FALSE(result->success);
        EXPECT_EQ(result->retriesLeft, -1);
    }
}

// The PIN's value goes out the way its own directory record declares: filled up where the record says so.
TEST(Pkcs15KeyObjectActivation, PinIsEncodedUnderItsOwnRecord)
{
    KeyLayerRig rig;
    auto padded = signaturePinRecord();
    padded.needsPadding = true;
    padded.hasPadChar = true;
    padded.padChar = 0x00;
    padded.storedLength = 8;
    rig.card.pin(kSignaturePinRef).value = paddedTo(8, kSignaturePinValue, 0x00);
    pkcs15::PKCS15Card card(rig.channel);

    const auto result = card.activateKeyObject(kSignatureKeyObject, kInSignatureDf, padded, kSignaturePinValue.view());

    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->success);
    const auto verify = firstWith(rig.card.log, 0x20);
    ASSERT_TRUE(verify.has_value());
    EXPECT_EQ(rig.card.log[*verify].data, paddedTo(8, kSignaturePinValue, 0x00));
}

// ---------------------------------------------------------------------------
// One step of the holder, two calls: the signature PIN leaves transport mode,
// then the signature key is activated under the new value.
// ---------------------------------------------------------------------------

namespace {

// A transport value of the length the PIN's values have. Made up.
const Secret kOrdinaryLengthTransportValue{"707070"};

// The card with keys whose signature PIN is in transport mode under a value as long as the PIN's own values:
// nothing but the card can tell such a value from the PIN's.
ScriptedSdoCard cardWhoseTransportValueHasAnOrdinaryLength()
{
    auto card = measuredCardWithKeys();
    card.pin(kSignaturePinRef).value = bytesOf(kOrdinaryLengthTransportValue);
    return card;
}

// The signature PIN and the signature key as the plugin publishes them right now, with nothing but reads sent.
struct Published
{
    std::optional<PinStatusEntry> pin;
    std::optional<KeyData> key;
};

Published publishedNow(CardPlugin& plugin, SdoRig& rig)
{
    const std::size_t mark = rig.card->log.size();
    Published now;
    const auto entries = plugin.getPINList(*rig.session);
    if (const auto* entry = entryOf(entries, kSignaturePinId))
        now.pin = *entry;
    const auto keys = plugin.readKeys(*rig.session);
    if (const auto* key = keyOf(keys, signatureKey().id))
        now.key = *key;
    EXPECT_TRUE(now.pin.has_value()) << "the signature PIN is not listed";
    EXPECT_TRUE(now.key.has_value()) << "the signature key is not listed";
    EXPECT_TRUE(commandsOtherThanReads(rig.card->log, mark).empty()) << "listing sent more than reads";
    return now;
}

} // namespace

// The two calls send four commands besides their reads, in this order and no other: the transport value
// presented, the PIN changed to the new value alone, the new value presented, the key object activated. The
// second call presents the PIN itself: nothing the first call was granted is left on the card.
TEST(Pkcs15TransportThenKey, TransportPinThenKeyActivation)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Combined Step Reader (both calls)", measuredCardWithKeys());
    const auto& log = rig.card->log;

    const auto pinChange = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);
    const std::size_t secondCall = log.size();
    // Between the calls the card holds nothing the transport value granted.
    EXPECT_TRUE(rig.card->acquired.empty());
    const auto keyActivation = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kNewValue);

    EXPECT_EQ(pinChange.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(pinChange.retriesLeft.has_value());
    EXPECT_EQ(keyActivation.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(keyActivation.retriesLeft.has_value());

    expectSameCommands(commandsOtherThanReads(log, 0),
                       {verifyWith(kSignaturePinRef, kTransport), changeToNewValueOnly(kSignaturePinRef, kNewValue),
                        verifyWith(kSignaturePinRef, kNewValue), expectedActivateObject(0x00, 0x46)});

    const auto first = firstWith(log, 0x20);
    const auto second = firstWith(log, 0x24);
    const auto third = firstWith(log, 0x20, secondCall);
    const auto fourth = firstWith(log, 0x44);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    ASSERT_TRUE(third.has_value());
    ASSERT_TRUE(fourth.has_value());
    // Each call sent its own two.
    EXPECT_LT(*second, secondCall);
    EXPECT_LT(*third, *fourth);
    EXPECT_TRUE(noSelectBetween(log, *first, *second));
    EXPECT_TRUE(noSelectBetween(log, *third, *fourth));
    EXPECT_EQ(lastFidSelectedBefore(log, *first), kSignatureDf);
    EXPECT_EQ(lastFidSelectedBefore(log, *third), kSignatureDf);

    // The key's own object is read right before the new value is presented and right after the key is
    // activated, in the DF the key lives in.
    const auto queries = signatureKeyQueries(log, secondCall);
    EXPECT_TRUE(std::ranges::find(queries, *third - 1) != queries.end())
        << "the PIN was presented without the key being read right before it";
    EXPECT_TRUE(std::ranges::find(queries, *fourth + 1) != queries.end())
        << "the key was not read back right after the command";

    // Nothing either value granted stays behind: the first call selects the application again after the change
    // and before it returns, the second after the key is activated.
    const auto clearedByTheFirstCall = std::find_if(
        log.begin() + static_cast<std::ptrdiff_t>(*second) + 1, log.begin() + static_cast<std::ptrdiff_t>(secondCall),
        [](const APDUCommand& cmd) { return cmd.ins == 0xA4 && cmd.p1 == 0x04; });
    EXPECT_NE(clearedByTheFirstCall, log.begin() + static_cast<std::ptrdiff_t>(secondCall))
        << "the first call did not select the application again after the change";
    EXPECT_TRUE(applicationSelectedAfter(log, *fourth));
    EXPECT_TRUE(rig.card->acquired.empty());

    // The same session sees both: the PIN in normal mode, the key active.
    const auto now = publishedNow(*host.plugin, rig);
    ASSERT_TRUE(now.pin.has_value());
    ASSERT_TRUE(now.key.has_value());
    EXPECT_EQ(now.pin->state, PinState::Operational);
    EXPECT_FALSE(now.pin->activatable);
    EXPECT_FALSE(now.key->activationPending);
    EXPECT_FALSE(now.key->activatable);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
}

// The other order does not work, and costs nothing: while the PIN is in transport mode the key's activation is
// refused before anything is presented, and the PIN is as it was. The change is still open afterwards.
TEST(Pkcs15TransportThenKey, KeyActivationBeforeThePinChangeIsRefused)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Combined Step Reader (key first)", measuredCardWithKeys());
    const auto& log = rig.card->log;

    const auto keyActivation = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kNewValue);

    EXPECT_EQ(keyActivation.outcome, PINResultOutcome::Unsupported);
    EXPECT_FALSE(keyActivation.retriesLeft.has_value());
    EXPECT_TRUE(commandsOtherThanReads(log, 0).empty());
    {
        const auto& pin = rig.card->pin(kSignaturePinRef);
        EXPECT_EQ(pin.retriesLeft, 3);
        EXPECT_NE(pin.transportAuthId, 0x00);
        EXPECT_EQ(pin.value, bytesOf(kTransport));
    }
    const auto before = publishedNow(*host.plugin, rig);
    ASSERT_TRUE(before.pin.has_value());
    ASSERT_TRUE(before.key.has_value());
    EXPECT_EQ(before.pin->state, PinState::Transport);
    EXPECT_TRUE(before.pin->activatable);
    EXPECT_TRUE(before.key->activationPending);

    const std::size_t mark = log.size();
    const auto pinChange = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);

    EXPECT_EQ(pinChange.outcome, PINResultOutcome::Ok);
    expectVerifyThenChange(log, mark, kSignaturePinRef, kTransport, kNewValue, kSignatureDf);
    const auto after = publishedNow(*host.plugin, rig);
    ASSERT_TRUE(after.pin.has_value());
    ASSERT_TRUE(after.key.has_value());
    EXPECT_EQ(after.pin->state, PinState::Operational);
    EXPECT_TRUE(after.key->activationPending);
}

// The first call succeeded and the second did not: the PIN is changed for good, the key still waits. Both are
// read from the card as they are.
TEST(Pkcs15TransportThenKey, PartialSuccessLeavesAChangedPinAndAPendingKey)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Combined Step Reader (key refused)", measuredCardWithKeys());
    const auto& log = rig.card->log;
    rig.card->refuseNext(0x44, 0x6985);

    const auto pinChange = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);
    const auto keyActivation = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kNewValue);

    EXPECT_EQ(pinChange.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(keyActivation.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(keyActivation.retriesLeft.has_value());
    EXPECT_FALSE(keyActivation.blocked);
    // The card was asked, once, and refused.
    expectSameCommands(commandsOtherThanReads(log, 0),
                       {verifyWith(kSignaturePinRef, kTransport), changeToNewValueOnly(kSignaturePinRef, kNewValue),
                        verifyWith(kSignaturePinRef, kNewValue), expectedActivateObject(0x00, 0x46)});
    EXPECT_TRUE(rig.card->acquired.empty());

    const auto now = publishedNow(*host.plugin, rig);
    ASSERT_TRUE(now.pin.has_value());
    ASSERT_TRUE(now.key.has_value());
    EXPECT_NE(now.pin->state, PinState::Transport);
    EXPECT_EQ(now.pin->state, PinState::Operational);
    EXPECT_TRUE(now.key->activationPending);
    EXPECT_TRUE(now.key->activatable);
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).value, bytesOf(kNewValue));
    EXPECT_EQ(rig.card->key(kSignatureKeyObject).lifeCycle, kDeactivated);

    // The key is still offered, and the same call with the same value now activates it.
    const std::size_t mark = log.size();
    const auto again = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kNewValue);
    EXPECT_EQ(again.outcome, PINResultOutcome::Ok);
    expectSameCommands(commandsOtherThanReads(log, mark),
                       {verifyWith(kSignaturePinRef, kNewValue), expectedActivateObject(0x00, 0x46)});
}

// Once the PIN is changed the transport value is a wrong PIN like any other: giving it to the second call is
// InvalidPin and spends one of the PIN's tries.
TEST(Pkcs15TransportThenKey, OldTransportValueNoLongerActivatesTheKey)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Combined Step Reader (old value)", cardWhoseTransportValueHasAnOrdinaryLength());
    const auto& log = rig.card->log;

    const auto pinChange =
        host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kOrdinaryLengthTransportValue, kNewValue);
    ASSERT_EQ(pinChange.outcome, PINResultOutcome::Ok);
    ASSERT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
    const std::size_t mark = log.size();

    const auto keyActivation =
        host.plugin->activateSigningKey(*rig.session, signatureKey().id, kOrdinaryLengthTransportValue);

    EXPECT_EQ(keyActivation.outcome, PINResultOutcome::InvalidPin);
    ASSERT_TRUE(keyActivation.retriesLeft.has_value());
    EXPECT_EQ(*keyActivation.retriesLeft, 2);
    EXPECT_FALSE(keyActivation.blocked);
    // The value was presented, and the key got no command.
    expectSameCommands(commandsOtherThanReads(log, mark),
                       {verifyWith(kSignaturePinRef, kOrdinaryLengthTransportValue)});
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 2);
    EXPECT_EQ(rig.card->key(kSignatureKeyObject).lifeCycle, kDeactivated);
    EXPECT_TRUE(rig.card->acquired.empty());

    // The listing shows the try that went, and the key still waiting.
    const auto now = publishedNow(*host.plugin, rig);
    ASSERT_TRUE(now.pin.has_value());
    ASSERT_TRUE(now.key.has_value());
    EXPECT_EQ(now.pin->state, PinState::Operational);
    ASSERT_TRUE(now.pin->retriesLeft.has_value());
    EXPECT_EQ(*now.pin->retriesLeft, 2);
    EXPECT_TRUE(now.key->activationPending);
}

// On the measured card the transport value is shorter than any value the PIN accepts. Given to the second call
// after the change, it is a value the PIN cannot be: InvalidPin before the card, and no try is spent on it.
TEST(Pkcs15TransportThenKey, TransportValueOfAnImpossibleLengthIsNotPresentedToTheChangedPin)
{
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    auto rig = measuredRig("Combined Step Reader (short old value)", measuredCardWithKeys());
    const auto& log = rig.card->log;
    ASSERT_LT(kTransport.view().size(), rig.card->pin(kSignaturePinRef).minLength);

    const auto pinChange = host.plugin->activateTransportPin(*rig.session, kSignaturePinId, kTransport, kNewValue);
    ASSERT_EQ(pinChange.outcome, PINResultOutcome::Ok);
    ASSERT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
    const std::size_t mark = log.size();

    const auto keyActivation = host.plugin->activateSigningKey(*rig.session, signatureKey().id, kTransport);

    EXPECT_EQ(keyActivation.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(keyActivation.retriesLeft.has_value());
    EXPECT_FALSE(keyActivation.blocked);
    EXPECT_EQ(countWith(log, 0x20, mark), 0u);
    EXPECT_TRUE(commandsOtherThanReads(log, mark).empty());
    EXPECT_EQ(rig.card->pin(kSignaturePinRef).retriesLeft, 3);
    EXPECT_EQ(rig.card->key(kSignatureKeyObject).lifeCycle, kDeactivated);
}
