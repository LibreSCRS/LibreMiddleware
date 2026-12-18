// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// An empty secret handed to the pkcs15 plugin reaches no card: every entry
// point that takes a secret answers InvalidPin, without a retry count, before
// it sends anything -- not a SELECT, not a read -- with the session plain and
// under secure messaging alike.
//
// Beside it, what the rule must leave alone: an unblock without a new value
// (an empty new value there means "no new value") and a deposit of an empty
// value (which erases the deposit).

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/SmProtocolRequest.h>

#include "Pkcs15PluginRig.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <ostream>
#include <string>
#include <variant>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::TestSupport::FakeCardRig;
using LibreSCRS::TestSupport::LifecycleCard;

using Rig = FakeCardRig<LifecycleCard>;
using Secret = LibreSCRS::Secure::String;

// The cards the plugin already knows, and one it does not: the rigs the
// characterisation of those cards is built from, each with the PIN its
// scenarios address.
struct CardCase
{
    const char* name;
    Rig (*make)(const std::string& readerName);
    PinId pin;
    PinId puk;
    bool onlyUnderSecureMessaging = false;
};

const PinId kUserPin{0x86, PinScope::Global, {}};
const PinId kSignaturePin{0x92, PinScope::Df, {0x0D, 0xF5}};
const PinId kPuk{0x93, PinScope::Global, {}};
const PinId kPlainPin{0x01, PinScope::Global, {}};

const std::vector<CardCase>& cardCases()
{
    using namespace LibreSCRS::TestSupport;
    static const std::vector<CardCase> kCards = {
        {"gen1", [](const std::string& reader) { return makeAppletSuiteGen1Rig(reader); }, kUserPin, kPuk},
        {"gen1Docp", [](const std::string& reader) { return makeAppletSuiteGen1RigWithDocp(reader); }, kUserPin, kPuk},
        {"gen1Transport", [](const std::string& reader) { return makeAppletSuiteGen1TransportSignRig(reader); },
         kSignaturePin, kPuk},
        {"issuerTool", [](const std::string& reader) { return makeIssuerToolFamilyRig(reader); }, kPlainPin, kPuk},
        {"noMarker", [](const std::string& reader) { return makeUnknownRig(reader); }, kPlainPin, kPuk},
        // The transport card behind a label that is no family's marker: it
        // resolves to its family under secure messaging only.
        {"genericLabel",
         [](const std::string& reader) { return makeAppletSuiteGen1TransportSignRig(reader, "PKCS15 eID"); },
         kSignaturePin, kPuk, true},
    };
    return kCards;
}

// All made up. The key is one no card here holds: the call is over before
// the plugin looks for it.
const Secret kNoValue{};
const Secret kValue{"1111"};
const Secret kOtherValue{"2222"};
const Secret kUnblockingValue{"11111111"};
const KeyId kSomeKey{{0xFA, 0x92, 0xE1, 0x96}};

// One call that hands an entry point exactly one empty secret.
struct EmptySecretCall
{
    const char* name;
    PINResult (*run)(CardPlugin& plugin, LibreSCRS::SmartCard::CardSession& session, const CardCase& card);
};

const std::vector<EmptySecretCall>& emptySecretCalls()
{
    using Session = LibreSCRS::SmartCard::CardSession;
    static const std::vector<EmptySecretCall> kCalls = {
        {"changePinEmptyOld",
         [](CardPlugin& p, Session& s, const CardCase& c) { return p.changePIN(s, c.pin, kNoValue, kOtherValue); }},
        {"changePinEmptyNew",
         [](CardPlugin& p, Session& s, const CardCase& c) { return p.changePIN(s, c.pin, kValue, kNoValue); }},
        {"activateTransportPinEmptyTransport",
         [](CardPlugin& p, Session& s, const CardCase& c) {
             return p.activateTransportPin(s, c.pin, kNoValue, kOtherValue);
         }},
        {"activateTransportPinEmptyNew",
         [](CardPlugin& p, Session& s, const CardCase& c) {
             return p.activateTransportPin(s, c.pin, kValue, kNoValue);
         }},
        {"activateSigningKeyEmptyPin",
         [](CardPlugin& p, Session& s, const CardCase& /*c*/) { return p.activateSigningKey(s, kSomeKey, kNoValue); }},
        {"unblockPinEmptyUnblockingCode",
         [](CardPlugin& p, Session& s, const CardCase& c) {
             return p.unblockPIN(s, c.pin, c.puk, kNoValue, kOtherValue);
         }},
    };
    return kCalls;
}

struct Case
{
    const CardCase* card;
    bool secureMessaging;
    const EmptySecretCall* call; // null: a case of the suite that makes its own calls

    [[nodiscard]] std::string name() const
    {
        std::string out = std::string(card->name) + (secureMessaging ? "_sm" : "_plain");
        return call != nullptr ? out + "_" + call->name : out;
    }
};

std::vector<Case> cardsAndModes()
{
    std::vector<Case> cases;
    for (const auto& card : cardCases()) {
        for (const bool secureMessaging : {false, true}) {
            if (card.onlyUnderSecureMessaging && !secureMessaging)
                continue;
            cases.push_back({&card, secureMessaging, nullptr});
        }
    }
    return cases;
}

std::vector<Case> everyEmptySecretCall()
{
    std::vector<Case> cases;
    for (const auto& base : cardsAndModes()) {
        for (const auto& call : emptySecretCalls())
            cases.push_back({base.card, base.secureMessaging, &call});
    }
    return cases;
}

std::string caseName(const ::testing::TestParamInfo<Case>& info)
{
    return info.param.name();
}

// The plugin and one card in a session, plain or under secure messaging.
class EmptySecretFixture : public ::testing::TestWithParam<Case>
{
protected:
    void SetUp() override
    {
        const Case& c = GetParam();
        plugin = LibreSCRS::TestSupport::loadPkcs15Plugin(registry);
        ASSERT_NE(plugin, nullptr);
        rig = c.card->make("Empty Secret " + c.name());
        if (c.secureMessaging) {
            rig = LibreSCRS::TestSupport::underSecureMessaging(std::move(rig), *plugin);
            const auto protocol = rig.session->activatedProtocol();
            ASSERT_TRUE(protocol.has_value());
            ASSERT_TRUE(std::holds_alternative<LibreSCRS::SmartCard::PaceRequest>(*protocol));
            ASSERT_TRUE(rig.session->hasLiveSecureChannel());
        } else {
            ASSERT_FALSE(rig.session->activatedProtocol().has_value());
        }
    }

    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    std::shared_ptr<CardPlugin> plugin;
    Rig rig;
};

class EmptySecretReachesNoCard : public EmptySecretFixture
{};

class EmptySecretLeavesOtherCallsAlone : public EmptySecretFixture
{};

} // namespace

// On a session nothing has been read in yet, so a call that got as far as
// looking at the card would show it.
TEST_P(EmptySecretReachesNoCard, IsRefusedAsInvalidPinWithNothingSent)
{
    const Case& c = GetParam();
    const std::size_t mark = rig.card->log.size();

    const PINResult result = c.call->run(*plugin, *rig.session, *c.card);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_FALSE(result.blocked);
    // The whole log, reads included.
    EXPECT_EQ(rig.card->log.size(), mark) << "the card received " << rig.card->log.size() - mark << " command(s)";
    EXPECT_EQ(rig.session->hasLiveSecureChannel(), c.secureMessaging);
}

// The same once the plugin has read the card: what it then knows about the
// PIN does not turn an empty value into a command.
TEST_P(EmptySecretReachesNoCard, IsRefusedTheSameOnceTheCardHasBeenRead)
{
    const Case& c = GetParam();
    ASSERT_FALSE(plugin->getPINList(*rig.session).empty());
    const std::size_t mark = rig.card->log.size();

    const PINResult result = c.call->run(*plugin, *rig.session, *c.card);

    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(rig.card->log.size(), mark) << "the card received " << rig.card->log.size() - mark << " command(s)";
}

INSTANTIATE_TEST_SUITE_P(, EmptySecretReachesNoCard, ::testing::ValuesIn(everyEmptySecretCall()), caseName);

// An unblock without a new value is a form of the call, not an empty secret:
// it is answered exactly as the same call with a new value is.
TEST_P(EmptySecretLeavesOtherCallsAlone, UnblockWithoutANewValueIsAnsweredAsWithOne)
{
    // This proves one thing only: the call is not refused as InvalidPin.
    // What it does instead is guarded by the recorded transcripts of the
    // unblock scenario.
    const Case& c = GetParam();
    const PINResult with = plugin->unblockPIN(*rig.session, c.card->pin, c.card->puk, kUnblockingValue, kOtherValue);
    const std::size_t mark = rig.card->log.size();

    const PINResult without = plugin->unblockPIN(*rig.session, c.card->pin, c.card->puk, kUnblockingValue, kNoValue);

    // No card here has a way to unblock a PIN, so both forms end where they
    // always have.
    EXPECT_EQ(with.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(without.outcome, with.outcome);
    EXPECT_EQ(without.retriesLeft, with.retriesLeft);
    EXPECT_EQ(without.blocked, with.blocked);
    for (std::size_t i = mark; i < rig.card->log.size(); ++i)
        EXPECT_TRUE(LibreSCRS::TestSupport::isCardRead(rig.card->log[i])) << "command " << i - mark;
}

// A deposit of an empty value erases the deposit and says so; it sends
// nothing either way.
TEST_P(EmptySecretLeavesOtherCallsAlone, DepositOfAnEmptyValueErasesAndSendsNothing)
{
    const Case& c = GetParam();
    const std::size_t mark = rig.card->log.size();

    EXPECT_TRUE(plugin->depositPin(*rig.session, c.card->pin, kNoValue));

    EXPECT_EQ(rig.card->log.size(), mark);
}

INSTANTIATE_TEST_SUITE_P(, EmptySecretLeavesOtherCallsAlone, ::testing::ValuesIn(cardsAndModes()), caseName);
