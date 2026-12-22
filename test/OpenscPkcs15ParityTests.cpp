// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// What the opensc and the pkcs15 plugin publish for one card of the second
// applet suite, each over the same scripted card: the state, the counters,
// the lengths and the offers of every PIN both publish, and of every key
// both name, whether it waits for its activation and whether it can be
// activated.
//
// The cards here differ from the measured one in one condition or one
// object each. They tell what the opensc plugin concludes from asking each
// condition's own number only, where the pkcs15 plugin goes on to search the
// DF: where that is the same, the two publish the same; where it is not, the
// case names the fields that differ and says what each plugin publishes.
//
// No hardware: both plugin .so files through the registry. The opensc plugin
// stands on a detached session that answers from the scripted card, the
// pkcs15 plugin on the rig of its own state tests.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <apdu.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include "OpenscScriptedSdoCard.h"
#include "Pkcs15CardStateRig.h"
#include "SecondSuiteStateScenarios.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::kScenarioSignaturePin;
using LibreSCRS::TestSupport::kScenarioUnblockingCode;
using LibreSCRS::TestSupport::kScenarioUserPin;
using LibreSCRS::TestSupport::OpenscScriptedSdoCard;
using LibreSCRS::TestSupport::ScriptedSdoCard;

using Answer = std::function<std::optional<APDUResponse>(const APDUCommand&)>;

/// ISO 7816-4 short or extended APDU back into the typed command the scripted
/// card reads.
APDUCommand typedCommand(std::span<const std::uint8_t> b)
{
    APDUCommand cmd{b[0], b[1], b[2], b[3], {}, 0, false};
    if (b.size() >= 7 && b[4] == 0x00) {
        const auto twoBytes = [&b](std::size_t at) { return static_cast<std::uint16_t>((b[at] << 8) | b[at + 1]); };
        if (b.size() == 7) {
            cmd.le = twoBytes(5);
            cmd.hasLe = true;
            return cmd;
        }
        const std::size_t lc = twoBytes(5);
        cmd.data.assign(b.begin() + 7, b.begin() + 7 + static_cast<std::ptrdiff_t>(lc));
        if (b.size() == 7 + lc + 2) {
            cmd.le = twoBytes(7 + lc);
            cmd.hasLe = true;
        }
        return cmd;
    }
    if (b.size() == 5) {
        cmd.le = b[4];
        cmd.hasLe = true;
    } else if (b.size() > 5) {
        const std::size_t lc = b[4];
        cmd.data.assign(b.begin() + 5, b.begin() + 5 + static_cast<std::ptrdiff_t>(lc));
        if (b.size() > 5 + lc) {
            cmd.le = b[5 + lc];
            cmd.hasLe = true;
        }
    }
    return cmd;
}

/// A detached session that answers from a scripted card.
struct OpenscStand
{
    explicit OpenscStand(const ScriptedSdoCard& state)
        : script(state), session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Parity Reader (opensc)"))
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes) { return script(typedCommand(bytes)); });
    }

    OpenscScriptedSdoCard script;
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;
};

/// Both plugins as a host loads them.
struct BothPlugins
{
    /// The sessions the opensc plugin was given: they outlive the plugin,
    /// which keeps what it bound on them until it goes.
    std::vector<std::unique_ptr<OpenscStand>> stands;
    LibreSCRS::Plugin::CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    std::shared_ptr<LibreSCRS::Plugin::CardPlugin> pkcs15 = named("pkcs15");
    std::shared_ptr<LibreSCRS::Plugin::CardPlugin> opensc = named("opensc");

    std::shared_ptr<LibreSCRS::Plugin::CardPlugin> named(std::string_view id)
    {
        for (const auto& p : registry.plugins()) {
            if (p->pluginId() == id)
                return p;
        }
        return nullptr;
    }
};

/// What one plugin published for the card.
struct Published
{
    std::vector<PinStatusEntry> pins;
    std::vector<KeyData> keys;
    /// Every command the card got for the PIN list, and for the keys.
    std::vector<APDUCommand> sentForPins, sentForKeys;
};

/// The card @p state through the pkcs15 plugin, with @p instead answering
/// in the card's place where it gives an answer.
Published throughPkcs15(const BothPlugins& host, const ScriptedSdoCard& state,
                        const std::function<Answer(const ScriptedSdoCard*)>& instead)
{
    auto rig = LibreSCRS::TestSupport::measuredRig("Parity Reader (pkcs15)", state);
    if (instead)
        LibreSCRS::TestSupport::answerInstead(rig, instead(rig.card.get()));
    Published out;
    out.pins = host.pkcs15->getPINList(*rig.session);
    out.sentForPins = rig.card->log;
    out.keys = host.pkcs15->readKeys(*rig.session);
    out.sentForKeys.assign(rig.card->log.begin() + static_cast<std::ptrdiff_t>(out.sentForPins.size()),
                           rig.card->log.end());
    return out;
}

/// The card @p state through the opensc plugin, likewise.
Published throughOpensc(BothPlugins& host, const ScriptedSdoCard& state,
                        const std::function<Answer(const ScriptedSdoCard*)>& instead)
{
    auto& stand = *host.stands.emplace_back(std::make_unique<OpenscStand>(state));
    auto& script = stand.script;
    auto& session = stand.session;
    Published out;
    if (!host.opensc->canHandleConnection(OpenscScriptedSdoCard::atr(), *session)) {
        ADD_FAILURE() << "the opensc plugin did not take the card";
        return out;
    }
    if (instead)
        script.answerInstead = instead(&script.card);
    const auto since = [&script](std::size_t from) {
        return std::vector<APDUCommand>(script.log.begin() + static_cast<std::ptrdiff_t>(from), script.log.end());
    };
    const std::size_t claimed = script.log.size();
    out.pins = host.opensc->getPINList(*session);
    out.sentForPins = since(claimed);
    const std::size_t listed = script.log.size();
    out.keys = host.opensc->readKeys(*session);
    out.sentForKeys = since(listed);
    EXPECT_TRUE(script.unexpected.empty())
        << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(script.unexpected.front());
    return out;
}

/// A field of a PIN record that the two plugins may be allowed to differ in.
enum class PinField {
    State,
    RetriesLeft,
    RetriesMax,
    UsesLeft,
    UsesMax,
    UnblocksLeft,
    MinLength,
    MaxLength,
    CanChange,
    Activatable,
    Unblockable,
    UnblockedBy,
    UnblockStyle,
    Recovery,
};

/// Every field of every PIN both publish is the same, except those of
/// @p allowed for the PIN they name.
void expectTheSamePins(const Published& opensc, const Published& pkcs15,
                       const std::vector<std::pair<LibreSCRS::Plugin::PinId, PinField>>& allowed = {})
{
    std::size_t compared = 0;
    for (const auto& a : opensc.pins) {
        const PinStatusEntry* b = LibreSCRS::TestSupport::entryOf(pkcs15.pins, a.id);
        if (b == nullptr)
            continue;
        ++compared;
        SCOPED_TRACE(a.label);
        const auto may = [&](PinField field) {
            for (const auto& [id, f] : allowed) {
                if (id == a.id && f == field)
                    return true;
            }
            return false;
        };
        if (!may(PinField::State)) {
            EXPECT_EQ(a.state, b->state);
        }
        if (!may(PinField::RetriesLeft)) {
            EXPECT_EQ(a.retriesLeft, b->retriesLeft);
        }
        if (!may(PinField::RetriesMax)) {
            EXPECT_EQ(a.retriesMax, b->retriesMax);
        }
        if (!may(PinField::UsesLeft)) {
            EXPECT_EQ(a.usesLeft, b->usesLeft);
        }
        if (!may(PinField::UsesMax)) {
            EXPECT_EQ(a.usesMax, b->usesMax);
        }
        if (!may(PinField::UnblocksLeft)) {
            EXPECT_EQ(a.unblocksLeft, b->unblocksLeft);
        }
        if (!may(PinField::MinLength)) {
            EXPECT_EQ(a.minLength, b->minLength);
        }
        if (!may(PinField::MaxLength)) {
            EXPECT_EQ(a.maxLength, b->maxLength);
        }
        if (!may(PinField::CanChange)) {
            EXPECT_EQ(a.canChange, b->canChange);
        }
        if (!may(PinField::Activatable)) {
            EXPECT_EQ(a.activatable, b->activatable);
        }
        if (!may(PinField::Unblockable)) {
            EXPECT_EQ(a.unblockable, b->unblockable);
        }
        if (!may(PinField::UnblockedBy)) {
            EXPECT_EQ(a.unblockedBy, b->unblockedBy);
        }
        if (!may(PinField::UnblockStyle)) {
            EXPECT_EQ(a.unblockStyle, b->unblockStyle);
        }
        if (!may(PinField::Recovery)) {
            EXPECT_EQ(a.recovery, b->recovery);
        }
    }
    EXPECT_EQ(compared, 3U) << "the two plugins do not publish the same three PINs";
}

/// Every key both name waits for its activation, and can be activated,
/// alike; except whether the key the directory lists under @p mayDiffer can
/// be activated.
void expectTheSameKeys(const Published& opensc, const Published& pkcs15,
                       std::optional<std::uint8_t> mayDiffer = std::nullopt)
{
    std::size_t compared = 0;
    for (const auto& a : opensc.keys) {
        const KeyData* b = LibreSCRS::TestSupport::keyOf(pkcs15.keys, a.id);
        if (b == nullptr)
            continue;
        ++compared;
        EXPECT_EQ(a.activationPending, b->activationPending);
        if (!mayDiffer || a.cardId != std::vector<std::uint8_t>{*mayDiffer}) {
            EXPECT_EQ(a.activatable, b->activatable);
        }
    }
    EXPECT_EQ(compared, 2U) << "the two plugins do not name the same two keys";
}

const PinStatusEntry& pinOf(const Published& published, const LibreSCRS::Plugin::PinId& id)
{
    static const PinStatusEntry none;
    const PinStatusEntry* entry = LibreSCRS::TestSupport::entryOf(published.pins, id);
    if (entry == nullptr) {
        ADD_FAILURE() << "the PIN is not listed";
        return none;
    }
    return *entry;
}

/// How many control parts of the object @p object were asked for in @p sent.
std::size_t controlQueriesOf(const std::vector<APDUCommand>& sent, std::uint8_t object)
{
    std::size_t count = 0;
    for (const auto& cmd : sent) {
        const auto& q = cmd.data;
        count += cmd.ins == 0xCB && q.size() == 10 && q[8] == 0x62 && q[6] == object ? 1 : 0;
    }
    return count;
}

} // namespace

// The measured card: both plugins publish the same.
TEST(OpenscPkcs15Parity, TheMeasuredCardIsPublishedAlike)
{
    BothPlugins host;
    ASSERT_NE(host.pkcs15, nullptr);
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::secondSuiteCardWithCertificates();
    const auto opensc = throughOpensc(host, state, {});
    const auto pkcs15 = throughPkcs15(host, state, {});
    expectTheSamePins(opensc, pkcs15);
    expectTheSameKeys(opensc, pkcs15);
}

// The change of the user PIN asks for the PIN's own identifier, the number
// its object holds in the root. Asking that number gives the PIN itself, and
// presenting it grants the change: both plugins offer it.
TEST(OpenscPkcs15Parity, AChangeGrantedByThePinItselfIsProven)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::cardWhoseUserPinChangeNamesItsOwnNumber();
    const auto opensc = throughOpensc(host, state, {});
    const auto pkcs15 = throughPkcs15(host, state, {});
    EXPECT_TRUE(pinOf(opensc, kScenarioUserPin).canChange);
    expectTheSamePins(opensc, pkcs15);
    expectTheSameKeys(opensc, pkcs15);
}

// The change of the signature PIN asks for the unblocking code's identifier,
// which no object of the signature DF holds. The pkcs15 plugin searches the
// DF, finds nothing there and concludes that only the other PIN grants the
// change: no change is offered. The opensc plugin asks only that number; the
// card does not hold it, which says nothing of the rest of the DF, and the
// offer is the row's. Everything else is the same.
TEST(OpenscPkcs15Parity, AChangeGrantedOnlyToAnotherPinIsTheRowsWhereOnlyItsNumberWasAsked)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::cardWhoseSignaturePinChangeNamesTheUnblockingCode();
    const auto opensc = throughOpensc(host, state, {});
    const auto pkcs15 = throughPkcs15(host, state, {});
    EXPECT_TRUE(pinOf(opensc, kScenarioSignaturePin).canChange);
    EXPECT_FALSE(pinOf(pkcs15, kScenarioSignaturePin).canChange);
    expectTheSamePins(opensc, pkcs15, {{kScenarioSignaturePin, PinField::CanChange}});
    expectTheSameKeys(opensc, pkcs15);
}

// The unblock of the signature PIN asks for the unblocking code's identifier
// alone. The pkcs15 plugin finds no state for it in the DF and takes the
// unblocking code as the one that grants the unblock: the holder unblocks
// with it. The opensc plugin, having asked only that number, cannot tell
// that no state of the DF grants it: no unblock is offered and the recovery
// is not known. Everything else is the same.
TEST(OpenscPkcs15Parity, AnUnblockGrantedOnlyToTheUnblockingCodeIsNotOfferedWhereOnlyItsNumberWasAsked)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::cardWhoseSignaturePinUnblockNamesTheUnblockingCode();
    const auto opensc = throughOpensc(host, state, {});
    const auto pkcs15 = throughPkcs15(host, state, {});

    const auto& viaOpensc = pinOf(opensc, kScenarioSignaturePin);
    EXPECT_FALSE(viaOpensc.unblockable);
    EXPECT_EQ(viaOpensc.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(viaOpensc.unblockedBy.has_value());
    const auto& viaPkcs15 = pinOf(pkcs15, kScenarioSignaturePin);
    EXPECT_EQ(viaPkcs15.recovery, PinRecovery::HolderViaPuk);
    EXPECT_EQ(viaPkcs15.unblockedBy, kScenarioUnblockingCode);

    expectTheSamePins(opensc, pkcs15,
                      {{kScenarioSignaturePin, PinField::Unblockable},
                       {kScenarioSignaturePin, PinField::UnblockedBy},
                       {kScenarioSignaturePin, PinField::UnblockStyle},
                       {kScenarioSignaturePin, PinField::Recovery}});
    expectTheSameKeys(opensc, pkcs15);
}

// The signature DF refuses to show the state 29, and does not hold 2C: the
// refusal may hide any object of the DF, so nothing after it is asked there
// for the PIN list -- not 22 -- and every open question of the DF stays open.
// Both plugins publish the same counters, states and offers, but for two
// fields that follow from each plugin's own rule:
//  - leaving transport mode of the signature PIN: with its change condition
//    open, that offer is the row's for the PIN's kind, and the opensc plugin
//    names the signature PIN as a user PIN, which its row does not take out
//    of transport mode;
//  - the activation of the signature key: the opensc plugin lists the keys
//    with a question of their own, the activation's 22, which the card
//    answers; the pkcs15 plugin asks it in the one search the refusal ended.
TEST(OpenscPkcs15Parity, ARefusalInADfLeavesItsQuestionsOpen)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::secondSuiteCardWithCertificates();
    const auto answered = std::make_shared<std::size_t>(0);
    const auto refuse29 = [&answered](const ScriptedSdoCard* card) {
        return LibreSCRS::TestSupport::controlPartRefusedIn(card, 0x0DF5, 0x29, 0x6982, answered);
    };
    const auto opensc = throughOpensc(host, state, refuse29);
    EXPECT_GT(*answered, 0U) << "the refusal was never given to the opensc plugin";
    EXPECT_EQ(controlQueriesOf(opensc.sentForPins, 0x22), 0U) << "a number was asked after the DF refused";
    *answered = 0;
    const auto pkcs15 = throughPkcs15(host, state, refuse29);
    EXPECT_GT(*answered, 0U) << "the refusal was never given to the pkcs15 plugin";

    EXPECT_FALSE(pinOf(opensc, kScenarioSignaturePin).activatable);
    EXPECT_TRUE(pinOf(pkcs15, kScenarioSignaturePin).activatable);
    expectTheSamePins(opensc, pkcs15, {{kScenarioSignaturePin, PinField::Activatable}});
    const auto signatureKey = std::ranges::find(opensc.keys, std::vector<std::uint8_t>{0x46}, &KeyData::cardId);
    ASSERT_NE(signatureKey, opensc.keys.end());
    EXPECT_TRUE(signatureKey->activatable);
    const KeyData* sameKey = LibreSCRS::TestSupport::keyOf(pkcs15.keys, signatureKey->id);
    ASSERT_NE(sameKey, nullptr);
    EXPECT_FALSE(sameKey->activatable);
    expectTheSameKeys(opensc, pkcs15, 0x46);
}

// The state the signature PIN's unblock asks for is held under the number
// its change asks for: the answer to 2C closes the question about 29, which
// is not asked. Both plugins publish the same.
TEST(OpenscPkcs15Parity, OneAnswerClosesAnotherQuestion)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    const auto state = LibreSCRS::TestSupport::cardWhoseStateOf29IsHeldUnder2C();
    const auto opensc = throughOpensc(host, state, {});
    EXPECT_GT(controlQueriesOf(opensc.sentForPins, 0x2C), 0U) << "rig: the number 2C was not asked";
    EXPECT_EQ(controlQueriesOf(opensc.sentForPins, 0x29), 0U) << "a question was asked after an answer closed it";
    const auto pkcs15 = throughPkcs15(host, state, {});
    expectTheSamePins(opensc, pkcs15);
    expectTheSameKeys(opensc, pkcs15);
}

// The unblocking code has no uses left, and the card refuses to show its
// usage part. What the card counts of its tries is in the control part,
// which was read: both plugins publish that count, and the code blocked.
TEST(OpenscPkcs15Parity, ACodeWithoutUsesKeepsTheCardsCountOfItsTries)
{
    BothPlugins host;
    ASSERT_NE(host.opensc, nullptr);
    auto state = LibreSCRS::TestSupport::secondSuiteCardWithCertificates();
    state.exhaustPukUses();
    const auto answered = std::make_shared<std::size_t>(0);
    LibreSCRS::TestSupport::StateScenario refusal;
    refusal.usageRefusal = LibreSCRS::TestSupport::UsageRefusal{0x13, 0x6982};
    const auto refuseTheUsagePart = [&](const ScriptedSdoCard*) {
        return LibreSCRS::TestSupport::answeredInsteadIn(refusal, answered);
    };
    const auto opensc = throughOpensc(host, state, refuseTheUsagePart);
    EXPECT_GT(*answered, 0U) << "the refusal was never given to the opensc plugin";
    *answered = 0;
    const auto pkcs15 = throughPkcs15(host, state, refuseTheUsagePart);
    EXPECT_GT(*answered, 0U) << "the refusal was never given to the pkcs15 plugin";

    const auto& viaOpensc = pinOf(opensc, kScenarioUnblockingCode);
    EXPECT_EQ(viaOpensc.state, LibreSCRS::Plugin::PinState::Blocked);
    EXPECT_EQ(viaOpensc.retriesLeft, state.pin(0x93).retriesLeft);
    expectTheSamePins(opensc, pkcs15);
    expectTheSameKeys(opensc, pkcs15);
}
