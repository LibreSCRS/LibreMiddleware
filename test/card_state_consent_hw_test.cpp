// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Operations on a real card that present a secret, each one run only when its
// own name is given.
//
// Every test here presents a PIN or an unblocking code to the card in the
// reader, and four of the six change the card for good. None of them can
// start by itself: a test runs only when LIBRESCRS_HW_CONSENT holds exactly
// the name of its step. Any other value -- unset, empty, "1", "yes", "all",
// the name of another step -- SKIPs it. One run therefore performs at most
// one step.
//
// | LIBRESCRS_HW_CONSENT           | goes through                        | same sequence on the scripted card |
// |--------------------------------|-------------------------------------|------------------------------------|
// | read-closed-objects            | the diagnostic entry: VERIFY of the | ScriptedSdoCard.                   |
// |                                | user PIN, then GET DATA             |   VerifyThenReadOfAClosedObject    |
// | verify-puk-from-signature-df   | the diagnostic entry: SELECT of the | ScriptedSdoCard.                   |
// |                                | signature DF, then VERIFY of the    |   PukVerifiedFromAnotherDf         |
// |                                | unblocking code under its global    |                                    |
// |                                | reference                           |                                    |
// | change-user-pin-and-back       | changePIN, twice                    | Pkcs15ChangeAfterVerify.*          |
// | reset-signature-pin-counter    | unblockPIN                          | Pkcs15UnblockAfterVerify.*         |
// | unblock-user-pin               | unblockPIN; SKIPs until the PIN     | Pkcs15UnblockAfterVerify.*         |
// |                                | list says the user PIN is           |                                    |
// |                                | unblockable                         |                                    |
// | activate-signature-pin-and-key | activateTransportPin, then          | Pkcs15TransportThenKey.*           |
// |                                | activateSigningKey, then sign, and  |                                    |
// |                                | the signature checked with the      |                                    |
// |                                | public key of the key directory     |                                    |
//
// The last column names the scripted suites of the pkcs15 plugin. Through the
// opensc plugin (LIBRESCRS_TEST_PLUGIN=opensc, below) the same four product
// steps run on the scripted card in OpenscSecondSuiteSteps.*: the change,
// leaving transport mode, the unblock and the activation of the key.
//
// The first two are not operations of the product: the plugin interface has
// no "present a PIN, then read" and no "present the unblocking code and do
// nothing else". They send their commands through the diagnostic entry, under
// the same rules as the rest. The other four go through the plugin interface
// and nothing else.
//
// The rules, the same for every step:
//   * Secrets come from the environment only: LIBRESCRS_TEST_PIN (the user
//     PIN), LIBRESCRS_TEST_PUK (the unblocking code),
//     LIBRESCRS_TEST_TRANSPORT_PIN (the signature PIN's transport value) and
//     LIBRESCRS_TEST_NEW_PIN (the value a step sets). A step SKIPs when one
//     it needs is missing. No value is ever printed.
//   * The first refused presentation ends the run: every later test SKIPs.
//     Nothing is presented a second time.
//   * Before any secret is used the state is read without one -- the PIN
//     list and the keys -- and the step SKIPs, printing what it read, unless
//     that state is exactly the one the step is written for, with every
//     counter it could spend from full.
//   * Right before the first presentation the state is read once more, by
//     whatever is about to present, and the step SKIPs unless it is still
//     the state that was judged.
//   * The steps are for a card on contact: a session under secure messaging
//     SKIPs.
//   * After the step the state is read again and held to what the step is to
//     leave behind.
//   * Once anything was presented the card is reset before the step ends, on
//     every way out, so that nothing a secret granted is left on the card.
//     Other clients of the reader see a card that was reset.
//   * The two diagnostic steps send a value as it is given, and never on a
//     guess: inside their transaction they read the card's authentication
//     object directory and SKIP unless it holds the record of the PIN to be
//     presented and that record declares neither padding nor a pad
//     character. The other four steps leave the encoding to the plugin.
//   * The two diagnostic steps select a DF the way the plugin was measured
//     to on a real card (P2 00, with Le). The suites that run the same
//     sequences on the scripted card select with P2 0C; the difference is
//     deliberate, and VERIFY and GET DATA are the same bytes in both.
//
// What a step leaves behind:
//   * read-closed-objects: nothing.
//   * verify-puk-from-signature-df: one use of the unblocking code.
//   * change-user-pin-and-back: nothing when both changes are accepted.
//     When one of them is not carried out the test says what is known about
//     the value the user PIN then holds, and no more than that.
//   * reset-signature-pin-counter: one reset of the signature PIN and one use
//     of the unblocking code; the PIN's value stays.
//   * unblock-user-pin: one use of the unblocking code and whatever the card
//     counts for the user PIN; where the card sets a value, the user PIN then
//     holds the value of LIBRESCRS_TEST_NEW_PIN.
//   * activate-signature-pin-and-key: cannot be undone. The signature PIN
//     leaves transport mode under the value of LIBRESCRS_TEST_NEW_PIN and
//     the signature key is activated. A card on which the first half is
//     already done -- the PIN in use, the key still waiting -- gets the
//     second half only: LIBRESCRS_TEST_NEW_PIN is then the PIN's value and
//     LIBRESCRS_TEST_TRANSPORT_PIN is not needed.
//
// The plugin the four product steps go through, and the state is read
// through, is named by LIBRESCRS_TEST_PLUGIN: "pkcs15" (the default, when
// unset) or "opensc". Any other value SKIPs every step. The rules above are
// the same for both; the two diagnostic steps call no plugin for their
// commands.
//
// Optional: LIBRESCRS_TEST_READER (exact reader name; default: every reader).
// With more than one card the plugin under test serves, the reader must be
// named.
//
// What is left granted after a call:
//   * The plugin ends each of its sequences by selecting the application
//     again, and whether that takes back what a PIN of the root granted has
//     not been measured. So the four steps that present a value and are not
//     the one-way activation -- verify-puk-from-signature-df,
//     change-user-pin-and-back, reset-signature-pin-counter and
//     unblock-user-pin -- ask the card afterwards, before the card is reset:
//     VERIFY with no data for the reference that was presented. That command
//     presents nothing and spends no try; the card answers with the tries
//     left, or with 9000 when the reference still reads as verified, which
//     also spends a use of a PIN that counts them. 9000
//     fails the step ("security status survived the clear"); so does an
//     answer that is neither, which decides nothing.
//   * Every reference these steps present lives in the root, so the question
//     is the first command after the plugin's own and no SELECT of the test
//     comes before it: a SELECT could take the status back itself, and the
//     answer would then credit the plugin with a clear it did not make.
//     verify-puk-from-signature-df calls no plugin, so it sends the plugin's
//     own clearing SELECT itself, and nothing else, before it asks.
//
// Nothing of the holder is printed: no label, no certificate, no serial
// number. The wire trace may be on: it prints the data of VERIFY, CHANGE
// REFERENCE DATA and RESET RETRY COUNTER as a count of bytes, never as bytes.
// The question above is a VERIFY too and shows as one with 0 bytes.

#include <gtest/gtest.h>

#include "HwReaderRig.h"
#include "Pkcs15CardStateRig.h"
#include "pin_guard.h"
#include "signature_verify.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <apdu.h>
#include <docp_parser.h>
#include <pkcs15_parser.h>
#include <pkcs15_types.h>
#include <pcsc_connection.h>
#include <pcsc_raw_diagnostic.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using LibreSCRS::Certificate::PublicKeyAlgorithm;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Internal::PCSCConnection;

namespace {

using LibreSCRS::Tests::E2E::depositPinIfTriesKnown;
using LibreSCRS::Tests::E2E::knownPinTriesLeft;
using LibreSCRS::Tests::E2E::kPinTriesNeeded;
using LibreSCRS::Tests::E2E::markPinFailedAndAbort;
using LibreSCRS::TestSupport::entryOf;
using LibreSCRS::TestSupport::kSignaturePinId;
using LibreSCRS::TestSupport::kUnblockingPinId;
using LibreSCRS::TestSupport::kUserPinId;
using LibreSCRS::TestSupport::HwReaderRig::envOpt;
using LibreSCRS::TestSupport::HwReaderRig::Findings;
using LibreSCRS::TestSupport::HwReaderRig::hex;
using LibreSCRS::TestSupport::HwReaderRig::openSession;
using LibreSCRS::TestSupport::HwReaderRig::pluginFor;
using LibreSCRS::TestSupport::HwReaderRig::readersUnderTest;
using LibreSCRS::TestSupport::HwReaderRig::text;

using Secret = LibreSCRS::Secure::String;

constexpr std::string_view kConsentVariable = "LIBRESCRS_HW_CONSENT";

// The steps. A test runs only when the consent variable holds its step.
constexpr std::string_view kStepReadClosedObjects = "read-closed-objects";
constexpr std::string_view kStepVerifyPukFromSignatureDf = "verify-puk-from-signature-df";
constexpr std::string_view kStepChangeUserPinAndBack = "change-user-pin-and-back";
constexpr std::string_view kStepResetSignaturePinCounter = "reset-signature-pin-counter";
constexpr std::string_view kStepUnblockUserPin = "unblock-user-pin";
constexpr std::string_view kStepActivateSignaturePinAndKey = "activate-signature-pin-and-key";

// Where each secret comes from.
constexpr const char* kUserPinVariable = "LIBRESCRS_TEST_PIN";
constexpr const char* kUnblockingCodeVariable = "LIBRESCRS_TEST_PUK";
constexpr const char* kTransportValueVariable = "LIBRESCRS_TEST_TRANSPORT_PIN";
constexpr const char* kNewValueVariable = "LIBRESCRS_TEST_NEW_PIN";

// The secrets a step needs.
enum Needs : unsigned {
    kNeedsUserPin = 1U << 0,
    kNeedsUnblockingCode = 1U << 1,
    kNeedsTransportValue = 1U << 2,
    kNeedsNewValue = 1U << 3,
};

// The plugin the steps go through: LIBRESCRS_TEST_PLUGIN names it, "pkcs15"
// when unset. Any other value names none, and every step SKIPs.
constexpr std::string_view kPluginVariable = "LIBRESCRS_TEST_PLUGIN";
constexpr std::array<std::string_view, 2> kPluginIds = {"pkcs15", "opensc"};

std::optional<std::string> pluginUnderTest()
{
    const auto named = envOpt(kPluginVariable);
    if (!named)
        return std::string{kPluginIds[0]};
    if (std::ranges::find(kPluginIds, *named) == kPluginIds.end())
        return std::nullopt;
    return std::string{*named};
}

// The card these steps are written for: the references of its PINs as its
// directory names them, its signature DF, and the number of its signature
// key's object there.
constexpr std::uint8_t kUserPinRef = 0x86;
constexpr std::uint8_t kUnblockingPinRef = 0x93;
// The global reference of the unblocking code, bit 8 clear: the card finds
// that PIN of the root from a DF below it only under this.
constexpr std::uint8_t kUnblockingPinGlobalRef = 0x13;
constexpr std::array<std::uint8_t, 2> kMf = {0x3F, 0x00};
constexpr std::array<std::uint8_t, 2> kSignatureDf = {0x0D, 0xF5};
// The numbers of the objects of the user PIN and of the unblocking code, both
// in the root.
constexpr std::uint8_t kUserPinObject = 0x06;
constexpr std::uint8_t kUnblockingPinObject = 0x13;
// The authentication object directory, as a path from the root.
constexpr std::array<std::uint8_t, 4> kAuthenticationObjectDirectory = {0x50, 0x15, 0x44, 0x08};
constexpr std::uint8_t kSignatureKeyObject = 0x46;
// The objects of the root that refuse to be read while nothing is presented.
constexpr std::array<std::uint8_t, 4> kClosedObjects = {0x05, 0x21, 0x22, 0x26};

constexpr std::uint16_t kSwOk = 0x9000;
constexpr std::uint16_t kSwSecurityStatusNotSatisfied = 0x6982;

// The life cycle of a key object that waits to be activated, and of an active
// one.
constexpr std::uint8_t kLifeCycleDeactivated = 0x04;
constexpr std::uint8_t kLifeCycleActive = 0x05;

// The secret in @p variable; empty when the variable is not set. No copy of
// the value is made on the way.
Secret secretFrom(const char* variable)
{
    const char* value = std::getenv(variable);
    return value != nullptr ? Secret{value} : Secret{};
}

std::span<const std::uint8_t> bytesOf(const Secret& secret)
{
    const std::string_view view = secret.view();
    return {reinterpret_cast<const std::uint8_t*>(view.data()), view.size()};
}

std::string hexOf(std::uint16_t statusWord)
{
    return hex(std::array<std::uint8_t, 2>{static_cast<std::uint8_t>(statusWord >> 8),
                                           static_cast<std::uint8_t>(statusWord & 0xFF)});
}

std::string_view text(PINResultOutcome o)
{
    switch (o) {
    case PINResultOutcome::Unspecified:
        return "Unspecified";
    case PINResultOutcome::Ok:
        return "Ok";
    case PINResultOutcome::UserCancelled:
        return "UserCancelled";
    case PINResultOutcome::MissingFields:
        return "MissingFields";
    case PINResultOutcome::InvalidPin:
        return "InvalidPin";
    case PINResultOutcome::Blocked:
        return "Blocked";
    case PINResultOutcome::PluginError:
        return "PluginError";
    case PINResultOutcome::Unsupported:
        return "Unsupported";
    case PINResultOutcome::KeyActivationFailed:
        return "KeyActivationFailed";
    }
    return "?";
}

// What a result says, without anything of the secret it was about.
std::string text(const PINResult& r)
{
    return std::string{text(r.outcome)} + " retriesLeft=" + text(r.retriesLeft) + " blocked=" + (r.blocked ? "1" : "0");
}

// The card refused what was presented: a try is spent.
bool refusedTheSecret(const PINResult& r)
{
    return r.outcome == PINResultOutcome::InvalidPin || r.outcome == PINResultOutcome::Blocked || r.blocked;
}

// What the plugin publishes about a card, read without presenting anything.
struct State
{
    std::vector<PinStatusEntry> pins;
    std::vector<KeyData> keys;

    [[nodiscard]] bool operator==(const State&) const noexcept = default;
};

State stateOf(const CardPlugin& plugin, CardSession& session)
{
    State s;
    s.pins = plugin.getPINList(session);
    s.keys = plugin.readKeys(session);
    return s;
}

// The state as lines: states, counters and offers. Nothing of the holder.
std::string text(const State& s)
{
    std::string out;
    for (const auto& p : s.pins) {
        out += "\n  pin " + text(p.id) + " kind=" + std::string{text(p.kind)} + " state=" + std::string{text(p.state)} +
               " retriesLeft=" + text(p.retriesLeft) + " retriesMax=" + text(p.retriesMax) +
               " usesLeft=" + text(p.usesLeft) + " usesMax=" + text(p.usesMax) +
               " unblocksLeft=" + text(p.unblocksLeft) + " canChange=" + (p.canChange ? "1" : "0") +
               " activatable=" + (p.activatable ? "1" : "0") + " unblockable=" + (p.unblockable ? "1" : "0") +
               " unblockedBy=" + text(p.unblockedBy) + " unblockStyle=" + std::string{text(p.unblockStyle)} +
               " recovery=" + std::string{text(p.recovery)} + " minLength=" + text(p.minLength) +
               " maxLength=" + text(p.maxLength);
    }
    for (std::size_t i = 0; i < s.keys.size(); ++i) {
        const auto& k = s.keys[i];
        out +=
            "\n  key[" + std::to_string(i) + "] pin=" + text(k.pin) + " protection=" + std::string{text(k.protection)} +
            " activationPending=" + (k.activationPending ? "1" : "0") + " activatable=" + (k.activatable ? "1" : "0") +
            " sign=" + (k.canSign ? "1" : "0") + " keyBits=" + std::to_string(k.keyInfo.bitLength);
    }
    return out;
}

void print(std::string_view when, const State& s)
{
    std::cout << "[consent] state " << when << ":" << text(s) << "\n";
}

std::string joined(const Findings& findings)
{
    std::string out;
    for (const auto& f : findings)
        out += (out.empty() ? "" : "; ") + f;
    return out;
}

// Adds to @p unmet unless the counter @p what of @p pin stands at exactly
// @p expected.
void requireCounter(Findings& unmet, const PinId& pin, const char* what, const std::optional<int>& read, int expected)
{
    if (read != expected)
        unmet.push_back("PIN " + text(pin) + ": " + what + " is " + text(read) + ", not " + std::to_string(expected));
}

// Adds to @p unmet unless the counter @p what of @p pin is known and above
// @p floor.
void requireMoreThan(Findings& unmet, const PinId& pin, const char* what, const std::optional<int>& read, int floor)
{
    if (!read || *read <= floor)
        unmet.push_back("PIN " + text(pin) + ": " + what + " is " + text(read) + ", not above " +
                        std::to_string(floor));
}

// The check every step makes before its first presentation, whatever it is
// about to present: the tries of the holder's PINs are known without
// presenting one and none has lost a try, and the tries of @p presented, the
// PIN whose value is about to go out, are known and full.
void requireFullTries(Findings& unmet, const State& s, const PinId& presented)
{
    const auto floor = knownPinTriesLeft(s.pins, nullptr);
    if (!floor)
        unmet.push_back("the tries left of the card's PINs are not all known");
    else if (*floor < kPinTriesNeeded)
        unmet.push_back("a PIN of the card has " + std::to_string(*floor) + " tries left, not " +
                        std::to_string(kPinTriesNeeded));
    const PinStatusEntry* p = entryOf(s.pins, presented);
    if (p == nullptr)
        unmet.push_back("the PIN list does not hold PIN " + text(presented));
    else if (!p->retriesLeft || !p->retriesMax || *p->retriesLeft != *p->retriesMax)
        unmet.push_back("PIN " + text(presented) + ": retriesLeft is " + text(p->retriesLeft) + " of " +
                        text(p->retriesMax) + ", not full");
}

// Adds to @p unmet when @p secret, named @p variable, cannot be a value of
// @p pin by the lengths the card publishes for it. Says nothing of the value
// but that.
void requireFittingLength(Findings& unmet, const State& s, const PinId& pin, const Secret& secret, const char* variable)
{
    const PinStatusEntry* p = entryOf(s.pins, pin);
    if (p == nullptr)
        return; // already unmet: requireFullTries or the step's own check says so
    if ((p->minLength && secret.size() < *p->minLength) || (p->maxLength && secret.size() > *p->maxLength))
        unmet.push_back(std::string{"the value of "} + variable + " is not of a length PIN " + text(pin) + " takes");
}

// How far a step is to move the counters of one PIN.
struct Move
{
    PinId pin;
    int tries = 0;
    int uses = 0;
    int unblocks = 0;
};

using Moves = std::vector<Move>;

// Says, before anything is presented, what the step is about to spend: every
// counter @p moves names, as it stands in @p before and as it is to stand
// afterwards, and @p forGood, what else the step changes that no counter
// shows.
void printSpends(const State& before, const Moves& moves, std::string_view forGood = {})
{
    std::string out;
    const auto one = [&](const PinId& pin, const char* what, const std::optional<int>& was, int move) {
        if (move == 0)
            return;
        out += (out.empty() ? "" : "; ") + ("PIN " + text(pin) + " " + what + " " + text(was) + " -> " +
                                            (was ? std::to_string(*was + move) : std::string{"-"}));
    };
    for (const auto& move : moves) {
        const PinStatusEntry* was = entryOf(before.pins, move.pin);
        if (was == nullptr)
            continue;
        one(move.pin, "retriesLeft", was->retriesLeft, move.tries);
        one(move.pin, "usesLeft", was->usesLeft, move.uses);
        one(move.pin, "unblocksLeft", was->unblocksLeft, move.unblocks);
    }
    if (out.empty())
        out = "no counter";
    if (!forGood.empty())
        out += "; for good: " + std::string{forGood};
    std::cout << "[consent] this step spends: " << out << "\n";
}

// Holds every counter of @p after to the one of @p before, moved by what
// @p moves names and by nothing else.
void expectCounters(const State& before, const State& after, const Moves& moves = {})
{
    EXPECT_EQ(before.pins.size(), after.pins.size()) << "the PIN list changed its length";
    const auto expectOne = [](const PinId& pin, const char* what, const std::optional<int>& was,
                              const std::optional<int>& is, int move) {
        const std::optional<int> expected = was ? std::optional<int>{*was + move} : std::nullopt;
        EXPECT_EQ(is, expected) << "PIN " << text(pin) << ": " << what << " was " << text(was) << ", is " << text(is)
                                << ", expected " << text(expected);
    };
    for (const auto& was : before.pins) {
        const PinStatusEntry* is = entryOf(after.pins, was.id);
        if (is == nullptr) {
            ADD_FAILURE() << "PIN " << text(was.id) << " vanished from the PIN list";
            continue;
        }
        Move move{was.id};
        for (const auto& m : moves) {
            if (m.pin == was.id)
                move = m;
        }
        expectOne(was.id, "retriesLeft", was.retriesLeft, is->retriesLeft, move.tries);
        expectOne(was.id, "usesLeft", was.usesLeft, is->usesLeft, move.uses);
        expectOne(was.id, "unblocksLeft", was.unblocksLeft, is->unblocksLeft, move.unblocks);
    }
}

// Empty when the card of @p session still shows @p before; otherwise both
// states, for the reason of a SKIP: what was judged is not what is there.
std::optional<std::string> movedSince(const State& before, const CardPlugin& plugin, CardSession& session)
{
    // The question after a step is a plain VERIFY, which would end the channel.
    if (session.hasLiveSecureChannel())
        return "the session is under secure messaging: these steps are for a card on contact";
    const State now = stateOf(plugin, session);
    if (now == before)
        return std::nullopt;
    return "the state changed between the reading that was judged and the presentation; nothing was presented."
           "\njudged:" +
           text(before) + "\nnow:" + text(now);
}

// The one card of a run, opened through the plugin under test of this build
// tree. The registry outlives the plugin and the session the plugin works on.
struct Card
{
    std::string reader;
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    std::optional<CardSession> session;
    std::shared_ptr<CardPlugin> plugin;
};

// Opens @p reader for the plugin under test; empty, with @p why, when the
// reader holds no card that plugin reads without a secret.
std::unique_ptr<Card> openCard(const std::string& reader, std::string& why)
{
    const auto pluginId = pluginUnderTest();
    if (!pluginId) {
        why = std::string{kPluginVariable} + " names no plugin these steps go through (pkcs15 or opensc)";
        return nullptr;
    }
    auto card = std::make_unique<Card>();
    card->reader = reader;
    if (card->registry.size() == 0) {
        why = std::string{"no plugins loaded from "} + PLUGIN_DIR;
        return nullptr;
    }
    auto opened = openSession(reader);
    if (!opened) {
        why = "reader \"" + reader + "\": " + std::string{text(opened.error().kind)};
        return nullptr;
    }
    card->session.emplace(std::move(*opened));
    card->plugin = pluginFor(card->registry, *card->session, *pluginId);
    if (!card->plugin) {
        why = "reader \"" + reader + "\": the " + *pluginId + " plugin does not serve the card";
        return nullptr;
    }
    if (card->plugin->preReadAuth(*card->session) != LibreSCRS::Auth::PreReadAuthMethod::None) {
        why = "reader \"" + reader + "\": the " + *pluginId + " plugin asks for a secret before reading";
        return nullptr;
    }
    return card;
}

// The one card a step works on: the only card among the readers under test
// that the plugin under test reads. Empty, with @p why, when there is none or
// more than one -- a step that changes a card does not pick one.
std::unique_ptr<Card> openTheCard(std::string& why)
{
    std::unique_ptr<Card> found;
    std::string reasons;
    for (const auto& reader : readersUnderTest()) {
        std::string reason;
        auto card = openCard(reader, reason);
        if (!card) {
            reasons += (reasons.empty() ? "" : "; ") + reason;
            continue;
        }
        if (found) {
            why = "more than one reader holds a card the plugin under test reads: name one with "
                  "LIBRESCRS_TEST_READER";
            return nullptr;
        }
        found = std::move(card);
    }
    if (!found)
        why = reasons.empty() ? std::string{"no readers"} : "no card to work on: " + reasons;
    return found;
}

// The card through the diagnostic entry, for the commands the plugin
// interface has no call for. It holds the card's transaction from open to
// the end: nothing of another client comes between two commands, and a
// command the card did not answer because it was reset is reported, never
// sent again. Once a secret has been presented the card is reset at the end,
// before the transaction is released, so that nothing the secret granted is
// left for whoever uses the card next.
class DiagnosticCard
{
public:
    // Empty, with @p why, when the reader does not open or its transaction is
    // not granted.
    static std::unique_ptr<DiagnosticCard> open(const std::string& reader, std::string& why)
    {
        auto opened = LibreSCRS::SmartCard::Internal::openRawDiagnostic(reader);
        if (!opened) {
            why = "the diagnostic entry did not open reader \"" + reader + "\"";
            return nullptr;
        }
        if (!(*opened)->beginTransaction()) {
            why = "the card's transaction was not granted on reader \"" + reader + "\"";
            return nullptr;
        }
        return std::unique_ptr<DiagnosticCard>(new DiagnosticCard(std::move(*opened)));
    }

    ~DiagnosticCard()
    {
        if (presented && !connection->reconnectWithReset())
            ADD_FAILURE() << "the card was not reset after a secret was presented: what it granted may still stand";
        connection->endTransaction();
    }

    DiagnosticCard(const DiagnosticCard&) = delete;
    DiagnosticCard& operator=(const DiagnosticCard&) = delete;

    // One command that carries no secret; empty when the card did not answer.
    std::optional<APDUResponse> send(const APDUCommand& command)
    {
        auto answer = connection->transmit(command);
        if (!answer)
            return std::nullopt;
        return std::move(*answer);
    }

    // The status word of selecting the file @p fid under what is current; 0
    // when the card did not answer.
    std::uint16_t select(std::array<std::uint8_t, 2> fid)
    {
        const auto answer = send(LibreSCRS::SmartCard::Internal::selectByFileId(fid[0], fid[1]));
        return answer ? answer->statusWord() : 0;
    }

    // The control parameters of the object @p number of the current DF.
    std::optional<APDUResponse> controlOf(std::uint8_t number)
    {
        return send(LibreSCRS::SmartCard::Internal::getDataDocp(number));
    }

    // The whole file at @p path from the root, read the way the plugin reads
    // a directory file; empty when it does not select or gives nothing.
    std::vector<std::uint8_t> fileAt(std::span<const std::uint8_t> path)
    {
        const auto selected = send(APDUCommand{.cla = 0x00,
                                               .ins = 0xA4,
                                               .p1 = 0x08,
                                               .p2 = 0x00,
                                               .data = {path.begin(), path.end()},
                                               .le = 0,
                                               .hasLe = true});
        if (!selected || selected->statusWord() != kSwOk)
            return {};
        // The plugin's own loop: ask for all that is left, take what comes,
        // stop at the end of the file or at the first refusal.
        constexpr std::size_t most = 32767;
        std::vector<std::uint8_t> file;
        while (file.size() < most) {
            const auto part = send(LibreSCRS::SmartCard::Internal::readBinary(
                static_cast<std::uint16_t>(file.size()), static_cast<std::uint16_t>(most - file.size())));
            if (!part)
                break;
            const bool atEnd = part->statusWord() == 0x6282 || (part->statusWord() == 0x6A86 && !file.empty());
            if (part->data.empty() || (!part->isSuccess() && !atEnd))
                break;
            file.insert(file.end(), part->data.begin(), part->data.end());
            if (atEnd)
                break;
        }
        return file;
    }

    // Whether @p reference reads as verified right now, in the current DF:
    // VERIFY with no data and no length. Nothing is presented and no try is
    // spent, so the card is not marked for a reset. The status word; 0 when
    // the card did not answer.
    std::uint16_t statusOf(std::uint8_t reference)
    {
        const auto answer = send(
            APDUCommand{.cla = 0x00, .ins = 0x20, .p1 = 0x00, .p2 = reference, .data = {}, .le = 0, .hasLe = false});
        return answer ? answer->statusWord() : 0;
    }

    // Selects the application by its name, the way the plugin does at the end
    // of a sequence to clear what a PIN granted: first without asking for the
    // file's description, then asking for it. Whether the card took either.
    bool selectApplication()
    {
        const std::vector<std::uint8_t> name(::pkcs15::kPkcs15Aid.begin(), ::pkcs15::kPkcs15Aid.end());
        for (const std::uint8_t p2 : {std::uint8_t{0x0C}, std::uint8_t{0x00}}) {
            const auto answer = send(LibreSCRS::SmartCard::Internal::selectByAID(name, p2));
            if (answer && answer->isSuccess())
                return true;
        }
        return false;
    }

    // From here on the card is reset when this object goes: something was
    // presented to the card, by this object or by the caller before it.
    void resetAtEnd() noexcept
    {
        presented = true;
    }

    // VERIFY of @p reference with @p value, once. The status word; 0 when the
    // card did not answer, which leaves open whether it took the value.
    std::uint16_t present(std::uint8_t reference, const Secret& value)
    {
        presented = true;
        APDUCommand command = LibreSCRS::SmartCard::Internal::verifyPIN(reference, bytesOf(value));
        const auto answer = connection->transmit(command);
        OPENSSL_cleanse(command.data.data(), command.data.size());
        return answer ? answer->statusWord() : 0;
    }

private:
    explicit DiagnosticCard(std::unique_ptr<PCSCConnection> opened) : connection(std::move(opened)) {}

    std::unique_ptr<PCSCConnection> connection;
    bool presented = false;
};

// The life cycle the signature key's object shows right now, read in the
// signature DF through the diagnostic entry without presenting anything.
// Empty, with @p why, when it is not read.
std::optional<std::uint8_t> signatureKeyLifeCycle(const std::string& reader, std::string& why)
{
    auto card = DiagnosticCard::open(reader, why);
    if (!card)
        return std::nullopt;
    if (card->select(kMf) != kSwOk || card->select(kSignatureDf) != kSwOk) {
        why = "the signature DF did not select";
        return std::nullopt;
    }
    const auto answer = card->controlOf(kSignatureKeyObject);
    if (!answer || answer->statusWord() != kSwOk) {
        why = "the signature key's object was not read";
        return std::nullopt;
    }
    const auto object = LibreSCRS::pkcs15::parseSdoControl(answer->data, kSignatureKeyObject);
    if (!object || !object->lifeCycle) {
        why = "the signature key's object shows no life cycle";
        return std::nullopt;
    }
    return object->lifeCycle;
}

// Asks @p card whether @p reference still reads as verified after @p after.
// The answer that clears it is the count of tries left (63Cx). 9000 means that
// what the presentation granted is still there; anything else decides nothing.
// Both fail the step, and neither stops it.
//
// The question goes to the DF the PIN was presented in, @p presentedIn,
// selected first from the root, under the reference that reaches the PIN
// from there: what a presentation grants is held where it was acquired, and
// asked from another DF a status that survived answers a count of tries just
// as a cleared one does. On this card a status survives that SELECT of the
// root and the DF (measured), so a count of tries says that nothing stands
// when the step ends.
//
// The question is asked only once the step is over and its clear sent: on a
// step that passes it finds nothing and spends nothing. When it does find
// the status standing, the card spends a use of a PIN that counts them
// (inferred from a control on the card, not measured per ask): the cost of
// that failure, also seen in the counters of the step.
void expectNothingLeftGranted(DiagnosticCard& card, std::uint8_t reference, std::array<std::uint8_t, 2> presentedIn,
                              std::string_view after)
{
    const std::string name = "reference " + hex(std::array<std::uint8_t, 1>{reference});
    if (card.select(kMf) != kSwOk || (presentedIn != kMf && card.select(presentedIn) != kSwOk)) {
        ADD_FAILURE() << "after " << after << ": the DF " << name
                      << " was presented in did not select; whether the security status survived the clear is not "
                         "known";
        return;
    }
    const std::uint16_t sw = card.statusOf(reference);
    std::cout << "[consent] after " << after << ": " << name << " asked for its status answers " << hexOf(sw) << "\n";
    if (sw == kSwOk) {
        ADD_FAILURE() << "security status survived the clear: after " << after << ", " << name
                      << " still reads as verified";
    } else if ((sw & 0xFFF0) != 0x63C0) {
        ADD_FAILURE() << "after " << after << ": " << name << " answered " << hexOf(sw)
                      << " to the status question, which is neither verified nor a count of tries; whether the "
                         "security status survived the clear is not known";
    }
}

// The same question after a call of the plugin, through a diagnostic entry of
// its own that presents nothing and so resets nothing.
void expectNothingLeftGranted(const std::string& reader, std::uint8_t reference,
                              std::array<std::uint8_t, 2> presentedIn, std::string_view after)
{
    std::string why;
    auto card = DiagnosticCard::open(reader, why);
    if (!card) {
        ADD_FAILURE() << "after " << after << ": " << why
                      << "; whether the security status survived the clear is not known";
        return;
    }
    expectNothingLeftGranted(*card, reference, presentedIn, after);
}

// Resets the card of a reader when it goes, once armed: the way out of a step
// that presented a secret through the plugin. The reset is the diagnostic
// card's own, so there is one such mechanism. Declared before the session of
// the step, so that the session is closed first.
class CardResetAtEnd
{
public:
    CardResetAtEnd() = default;
    CardResetAtEnd(const CardResetAtEnd&) = delete;
    CardResetAtEnd& operator=(const CardResetAtEnd&) = delete;

    void arm(std::string readerName)
    {
        reader = std::move(readerName);
    }

    ~CardResetAtEnd()
    {
        if (!reader)
            return;
        std::string why;
        if (auto card = DiagnosticCard::open(*reader, why))
            card->resetAtEnd();
        else
            ADD_FAILURE() << "the card was not reset after a secret was presented: " << why;
    }

private:
    std::optional<std::string> reader;
};

// What stands against sending a value to @p reference as it is given, checked
// through @p card inside its transaction with nothing presented yet. Two
// things. The card's authentication object directory must hold the record of
// that reference and the record must declare neither padding nor a pad
// character: a value is not sent in an encoding that was guessed. And the
// PIN's own object, number @p object in the root, must show the tries and the
// uses @p judged was listed with: what a presentation spends from is what
// was judged. Leaves the root current.
Findings unmetBeforeARawPresentation(DiagnosticCard& card, std::uint8_t reference, std::uint8_t object,
                                     const PinStatusEntry& judged)
{
    Findings unmet;
    const std::string name = "reference " + hex(std::array<std::uint8_t, 1>{reference});

    std::vector<::pkcs15::PinInfo> records;
    try {
        records = ::pkcs15::parseAODF(card.fileAt(kAuthenticationObjectDirectory));
    } catch (const std::exception&) {
        unmet.push_back("the authentication object directory does not parse");
    }
    const auto record = std::ranges::find(records, reference, &::pkcs15::PinInfo::pinReference);
    if (record == records.end()) {
        unmet.push_back("the authentication object directory holds no record of " + name +
                        ": how the card takes its value is not known");
    } else {
        if (record->needsPadding)
            unmet.push_back("the directory record of " + name + " declares padding: this step sends a value as given");
        if (record->hasPadChar)
            unmet.push_back("the directory record of " + name +
                            " carries a pad character: this step sends a value as given");
    }

    if (card.select(kMf) != kSwOk) {
        unmet.push_back("the root did not select");
        return unmet;
    }
    const auto answer = card.controlOf(object);
    const auto read = answer && answer->statusWord() == kSwOk ? LibreSCRS::pkcs15::parseSdoControl(answer->data, object)
                                                              : std::nullopt;
    if (!read) {
        unmet.push_back("the object of " + name + " was not read right before the presentation");
        return unmet;
    }
    const auto same = [&](const char* what, const std::optional<int>& now, const std::optional<int>& listed) {
        if (now != listed) {
            unmet.push_back(name + ": " + what + " is " + text(now) +
                            " right before the presentation, the listing "
                            "that was judged said " +
                            text(listed));
        }
    };
    same("retriesLeft", read->counters.retriesLeft, judged.retriesLeft);
    same("retriesMax", read->counters.retriesMax, judged.retriesMax);
    same("usesLeft", read->counters.usesLeft, judged.usesLeft);
    same("usesMax", read->counters.usesMax, judged.usesMax);
    return unmet;
}

// The hash a key of @p bits signs, and the mechanism that names it; empty
// for a size this test has no mechanism for.
struct HashChoice
{
    SignMechanism mechanism;
    const EVP_MD* (*digest)();
};

std::optional<HashChoice> hashFor(int bits)
{
    switch (bits) {
    case 256:
        return HashChoice{SignMechanism::ECDSA_SHA256, &EVP_sha256};
    case 384:
        return HashChoice{SignMechanism::ECDSA_SHA384, &EVP_sha384};
    case 521:
        return HashChoice{SignMechanism::ECDSA_SHA512, &EVP_sha512};
    default:
        return std::nullopt;
    }
}

std::vector<std::uint8_t> digestOf(const EVP_MD* md, std::string_view message)
{
    std::vector<std::uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int length = 0;
    if (EVP_Digest(message.data(), message.size(), out.data(), &length, md, nullptr) != 1)
        length = 0;
    out.resize(length);
    return out;
}

// The keys under the signature PIN that wait for an activation the plugin
// can run.
std::vector<const KeyData*> pendingSignatureKeys(const State& s)
{
    std::vector<const KeyData*> out;
    for (const auto& k : s.keys) {
        if (k.pin == std::optional{kSignaturePinId} && k.activationPending && k.activatable)
            out.push_back(&k);
    }
    return out;
}

class CardStateConsentHw : public ::testing::Test
{
protected:
    // The gate every test passes first. SKIPs when an earlier test of this
    // run had a secret refused; unless the consent variable holds exactly
    // @p step; when the plugin variable names no plugin of these steps; and
    // when a secret among @p needs is missing. The caller
    // returns when IsSkipped().
    void consentGate(std::string_view step, unsigned needs)
    {
        SKIP_IF_PIN_FAILED();
        const auto consent = envOpt(kConsentVariable);
        if (!consent)
            GTEST_SKIP() << kConsentVariable << " not set";
        if (*consent != step)
            GTEST_SKIP() << kConsentVariable << " does not name the step " << step;
        if (!pluginUnderTest())
            GTEST_SKIP() << kPluginVariable << " names no plugin these steps go through (pkcs15 or opensc)";
        if ((needs & kNeedsUserPin) != 0)
            REQUIRE_ENV("LIBRESCRS_TEST_PIN");
        if ((needs & kNeedsUnblockingCode) != 0)
            REQUIRE_ENV("LIBRESCRS_TEST_PUK");
        if ((needs & kNeedsTransportValue) != 0)
            REQUIRE_ENV("LIBRESCRS_TEST_TRANSPORT_PIN");
        if ((needs & kNeedsNewValue) != 0)
            REQUIRE_ENV("LIBRESCRS_TEST_NEW_PIN");
    }

    // The state of @p reader's card, read through a session of its own that
    // is closed again; empty, with a failure, when the card is no longer
    // read.
    static std::optional<State> stateThroughAFreshSession(const std::string& reader)
    {
        std::string why;
        const auto card = openCard(reader, why);
        if (!card) {
            ADD_FAILURE() << "the card was read before the step and is not read after it: " << why;
            return std::nullopt;
        }
        return stateOf(*card->plugin, *card->session);
    }
};

} // namespace

// The user PIN is presented in the root and the root's closed objects are
// asked for again. Whether they open is what the step measures; that the PIN
// was accepted and that reading cost nothing is what it claims.
TEST_F(CardStateConsentHw, ReadClosedObjects)
{
    consentGate(kStepReadClosedObjects, kNeedsUserPin);
    if (IsSkipped())
        return;
    const Secret userPin = secretFrom(kUserPinVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const State before = stateOf(*card->plugin, *card->session);
    print("before", before);

    Findings unmet;
    requireFullTries(unmet, before, kUserPinId);
    const PinStatusEntry* user = entryOf(before.pins, kUserPinId);
    if (user != nullptr) {
        if (user->state != PinState::Operational)
            unmet.push_back("the user PIN is " + std::string{text(user->state)} + ", not Operational");
        requireCounter(unmet, kUserPinId, "retriesLeft", user->retriesLeft, 3);
        requireCounter(unmet, kUserPinId, "retriesMax", user->retriesMax, 3);
    }
    requireFittingLength(unmet, before, kUserPinId, userPin, kUserPinVariable);
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);

    // The session is closed: from here to the reading after the step the
    // diagnostic entry is this process's only way to the card.
    const std::string reader = card->reader;
    card.reset();

    {
        auto diagnostic = DiagnosticCard::open(reader, why);
        if (!diagnostic)
            GTEST_SKIP() << why;
        // Inside the transaction, nothing presented yet: how the card takes
        // the value, and that the PIN's counters are the ones judged.
        unmet = unmetBeforeARawPresentation(*diagnostic, kUserPinRef, kUserPinObject, *user);
        // Each closed object must still refuse, or there is nothing for the
        // PIN to open. The root is current.
        if (unmet.empty()) {
            for (const std::uint8_t number : kClosedObjects) {
                const auto closed = diagnostic->controlOf(number);
                const std::uint16_t sw = closed ? closed->statusWord() : 0;
                if (sw != kSwSecurityStatusNotSatisfied) {
                    unmet.push_back("object " + hex(std::array<std::uint8_t, 1>{number}) + " answers " + hexOf(sw) +
                                    " before anything is presented, not " + hexOf(kSwSecurityStatusNotSatisfied));
                }
            }
        }
        if (!unmet.empty()) {
            GTEST_SKIP() << "nothing was presented: " << joined(unmet)
                         << "\nthe state that was judged:" << text(before);
        }

        printSpends(before, {});

        // The one presentation of this step, with nothing between it and the
        // reads that follow.
        if (const auto sw = diagnostic->present(kUserPinRef, userPin); sw != kSwOk) {
            markPinFailedAndAbort(__LINE__, "the card answered " + hexOf(sw) + " to the user PIN");
            return;
        }

        for (const std::uint8_t number : kClosedObjects) {
            const auto answer = diagnostic->controlOf(number);
            const std::string name = "object " + hex(std::array<std::uint8_t, 1>{number});
            if (!answer) {
                ADD_FAILURE() << name << " was not answered";
                continue;
            }
            const std::uint16_t sw = answer->statusWord();
            std::cout << "[consent] " << name << " after the user PIN: " << hexOf(sw);
            if (sw == kSwOk) {
                const auto object = LibreSCRS::pkcs15::parseSdoControl(answer->data, number);
                std::cout << " control=" << hex(answer->data) << " readAsItsObject=" << (object.has_value() ? 1 : 0);
            }
            std::cout << "\n";
            // It opens, or it stays as closed as it was.
            EXPECT_TRUE(sw == kSwOk || sw == kSwSecurityStatusNotSatisfied) << name << " answered " << hexOf(sw);
        }
    }

    const auto after = stateThroughAFreshSession(reader);
    ASSERT_TRUE(after.has_value());
    print("after", *after);
    const PinStatusEntry* now = entryOf(after->pins, kUserPinId);
    ASSERT_NE(now, nullptr);
    EXPECT_EQ(now->state, PinState::Operational);
    EXPECT_EQ(now->retriesLeft, 3);
    expectCounters(before, *after);
}

// The unblocking code lives in the root. It is presented while the signature
// DF is current, with nothing after it: that the card takes it from there is
// what resetting the signature PIN's tries rests on.
TEST_F(CardStateConsentHw, VerifyPukFromSignatureDf)
{
    consentGate(kStepVerifyPukFromSignatureDf, kNeedsUnblockingCode);
    if (IsSkipped())
        return;
    const Secret unblockingCode = secretFrom(kUnblockingCodeVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const State before = stateOf(*card->plugin, *card->session);
    print("before", before);

    Findings unmet;
    requireFullTries(unmet, before, kUnblockingPinId);
    const PinStatusEntry* puk = entryOf(before.pins, kUnblockingPinId);
    if (puk != nullptr) {
        requireCounter(unmet, kUnblockingPinId, "retriesLeft", puk->retriesLeft, 5);
        requireCounter(unmet, kUnblockingPinId, "retriesMax", puk->retriesMax, 5);
        requireMoreThan(unmet, kUnblockingPinId, "usesLeft", puk->usesLeft, 1);
    }
    requireFittingLength(unmet, before, kUnblockingPinId, unblockingCode, kUnblockingCodeVariable);
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);
    // One use of the unblocking code, and nothing else.
    const Moves spends = {Move{.pin = kUnblockingPinId, .uses = -1}};

    const std::string reader = card->reader;
    card.reset();

    {
        auto diagnostic = DiagnosticCard::open(reader, why);
        if (!diagnostic)
            GTEST_SKIP() << why;
        // Inside the transaction, nothing presented yet: how the card takes
        // the value, and that the code's counters are the ones judged.
        unmet = unmetBeforeARawPresentation(*diagnostic, kUnblockingPinRef, kUnblockingPinObject, *puk);
        if (!unmet.empty()) {
            GTEST_SKIP() << "nothing was presented: " << joined(unmet)
                         << "\nthe state that was judged:" << text(before);
        }
        // The root is current; the signature DF is selected under it.
        if (const auto sw = diagnostic->select(kSignatureDf); sw != kSwOk)
            GTEST_SKIP() << "nothing was presented: the signature DF did not select: " << hexOf(sw);
        printSpends(before, spends);

        // The signature DF is current and nothing comes between its SELECT
        // and this: the one presentation of the step.
        const auto sw = diagnostic->present(kUnblockingPinGlobalRef, unblockingCode);
        if (sw != kSwOk) {
            markPinFailedAndAbort(__LINE__, "the card answered " + hexOf(sw) +
                                                " to the unblocking code presented in the signature DF");
            return;
        }
        std::cout << "[consent] the unblocking code was accepted while the signature DF was current\n";

        // No plugin was called, so the plugin's clear is sent here: the
        // application selected by its name. Then the question, before this
        // object resets the card.
        if (!diagnostic->selectApplication())
            ADD_FAILURE() << "the application did not select by its name: the clear the plugin uses was not sent";
        expectNothingLeftGranted(*diagnostic, kUnblockingPinGlobalRef, kSignatureDf,
                                 "the application was selected again");
    }

    const auto after = stateThroughAFreshSession(reader);
    ASSERT_TRUE(after.has_value());
    print("after", *after);
    const PinStatusEntry* now = entryOf(after->pins, kUnblockingPinId);
    ASSERT_NE(now, nullptr);
    EXPECT_EQ(now->retriesLeft, 5);
    expectCounters(before, *after, spends);
}

// The user PIN is changed to the new value and back to the one it had.
TEST_F(CardStateConsentHw, ChangeUserPinAndBack)
{
    consentGate(kStepChangeUserPinAndBack, kNeedsUserPin | kNeedsNewValue);
    if (IsSkipped())
        return;
    // Before the session, so that it goes after it.
    CardResetAtEnd resetAtEnd;
    const Secret userPin = secretFrom(kUserPinVariable);
    const Secret newValue = secretFrom(kNewValueVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const CardPlugin& plugin = *card->plugin;
    CardSession& session = *card->session;
    const State before = stateOf(plugin, session);
    print("before", before);

    Findings unmet;
    requireFullTries(unmet, before, kUserPinId);
    if (const PinStatusEntry* user = entryOf(before.pins, kUserPinId)) {
        if (user->state != PinState::Operational)
            unmet.push_back("the user PIN is " + std::string{text(user->state)} + ", not Operational");
        requireCounter(unmet, kUserPinId, "retriesLeft", user->retriesLeft, 3);
        requireCounter(unmet, kUserPinId, "retriesMax", user->retriesMax, 3);
        if (!user->canChange)
            unmet.push_back("the user PIN is not offered for a change");
    }
    requireFittingLength(unmet, before, kUserPinId, userPin, kUserPinVariable);
    requireFittingLength(unmet, before, kUserPinId, newValue, kNewValueVariable);
    if (userPin == newValue)
        unmet.push_back(std::string{"the values of "} + kUserPinVariable + " and " + kNewValueVariable + " are equal");
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);
    if (const auto moved = movedSince(before, plugin, session))
        GTEST_SKIP() << *moved;

    printSpends(before, {});

    resetAtEnd.arm(card->reader);
    const PINResult there = plugin.changePIN(session, kUserPinId, userPin, newValue);
    std::cout << "[consent] change to the new value: " << text(there) << "\n";
    if (refusedTheSecret(there)) {
        markPinFailedAndAbort(__LINE__, "the user PIN was refused: " + text(there));
        return;
    }
    expectNothingLeftGranted(card->reader, kUserPinRef, kMf, "the change to the new value");
    if (!there.ok()) {
        // Not a refusal of the PIN, and no try is to be gone. Whether the
        // card took the new value before the call went wrong is not known.
        const State now = stateOf(plugin, session);
        print("after the change that was not carried out", now);
        expectCounters(before, now);
        // Latches the run: which value the PIN holds is not known.
        markPinFailedAndAbort(__LINE__,
                              "the change of the user PIN was not carried out (" + text(there) +
                                  "): the user PIN may hold either value; read the state before presenting either");
        return;
    }

    const State between = stateOf(plugin, session);
    print("between the two changes", between);
    if (const PinStatusEntry* user = entryOf(between.pins, kUserPinId)) {
        EXPECT_EQ(user->state, PinState::Operational);
        EXPECT_EQ(user->retriesLeft, 3);
    } else {
        ADD_FAILURE() << "the user PIN vanished from the PIN list";
    }

    const PINResult back = plugin.changePIN(session, kUserPinId, newValue, userPin);
    std::cout << "[consent] change back: " << text(back) << "\n";
    expectNothingLeftGranted(card->reader, kUserPinRef, kMf, "the change back");
    if (!back.ok()) {
        // Latches the run. The first change was reported carried out and
        // this one was not: which of the two values the PIN holds is not
        // claimed here.
        print("after the change back that was not carried out", stateOf(plugin, session));
        markPinFailedAndAbort(__LINE__,
                              "the change back was not carried out (" + text(back) +
                                  "): the user PIN may hold either value; read the state before presenting either");
        return;
    }

    const State after = stateOf(plugin, session);
    print("after", after);
    const PinStatusEntry* user = entryOf(after.pins, kUserPinId);
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->state, PinState::Operational);
    EXPECT_EQ(user->retriesLeft, 3);
    EXPECT_TRUE(user->canChange);
    expectCounters(before, after);
}

// The unblocking code resets the tries of the signature PIN. The PIN keeps
// its value and its mode; one of its resets and one use of the unblocking
// code are spent.
TEST_F(CardStateConsentHw, ResetSignaturePinCounter)
{
    consentGate(kStepResetSignaturePinCounter, kNeedsUnblockingCode);
    if (IsSkipped())
        return;
    // Before the session, so that it goes after it.
    CardResetAtEnd resetAtEnd;
    const Secret unblockingCode = secretFrom(kUnblockingCodeVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const CardPlugin& plugin = *card->plugin;
    CardSession& session = *card->session;
    const State before = stateOf(plugin, session);
    print("before", before);

    Findings unmet;
    requireFullTries(unmet, before, kUnblockingPinId);
    const PinStatusEntry* signature = entryOf(before.pins, kSignaturePinId);
    if (signature == nullptr) {
        unmet.push_back("the PIN list does not hold the signature PIN");
    } else {
        if (!signature->unblockable)
            unmet.push_back("the signature PIN is not unblockable");
        if (signature->unblockStyle != UnblockStyle::ResetOnly)
            unmet.push_back("the signature PIN's unblockStyle is " + std::string{text(signature->unblockStyle)} +
                            ", not ResetOnly");
        if (signature->unblockedBy != std::optional{kUnblockingPinId})
            unmet.push_back("the signature PIN's unblockedBy is " + text(signature->unblockedBy));
        requireMoreThan(unmet, kSignaturePinId, "unblocksLeft", signature->unblocksLeft, 1);
        // Measured only over full tries: there the reset spends no unblock.
        // What a reset that gives tries back spends is not asserted here.
        requireFullTries(unmet, before, kSignaturePinId);
    }
    if (const PinStatusEntry* puk = entryOf(before.pins, kUnblockingPinId))
        requireMoreThan(unmet, kUnblockingPinId, "usesLeft", puk->usesLeft, 1);
    requireFittingLength(unmet, before, kUnblockingPinId, unblockingCode, kUnblockingCodeVariable);
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);
    const PinState stateBefore = signature->state;
    const Moves spends = {Move{.pin = kUnblockingPinId, .uses = -1}};
    if (const auto moved = movedSince(before, plugin, session))
        GTEST_SKIP() << *moved;
    printSpends(before, spends);

    // No new value: the card keeps the one the PIN has.
    resetAtEnd.arm(card->reader);
    const PINResult reset = plugin.unblockPIN(session, kSignaturePinId, kUnblockingPinId, unblockingCode, Secret{});
    std::cout << "[consent] reset of the signature PIN's tries: " << text(reset) << "\n";
    if (refusedTheSecret(reset)) {
        markPinFailedAndAbort(__LINE__, "the unblocking code was refused: " + text(reset));
        return;
    }
    expectNothingLeftGranted(card->reader, kUnblockingPinGlobalRef, kSignatureDf,
                             "the reset of the signature PIN's tries");

    const State after = stateOf(plugin, session);
    print("after", after);
    EXPECT_EQ(reset.outcome, PINResultOutcome::Ok);
    const PinStatusEntry* now = entryOf(after.pins, kSignaturePinId);
    ASSERT_NE(now, nullptr);
    EXPECT_EQ(now->state, stateBefore) << "the reset moved the PIN out of the mode it was in";
    EXPECT_TRUE(now->retriesLeft.has_value());
    EXPECT_EQ(now->retriesLeft, now->retriesMax);
    if (reset.ok())
        expectCounters(before, after, spends);
}

// The unblocking code unblocks the user PIN. Until the PIN list offers that,
// the step SKIPs: on the card these steps were written for the user PIN's
// unblock condition does not resolve, and nothing is presented on a guess.
TEST_F(CardStateConsentHw, UnblockUserPin)
{
    consentGate(kStepUnblockUserPin, kNeedsUnblockingCode | kNeedsNewValue);
    if (IsSkipped())
        return;
    // Before the session, so that it goes after it.
    CardResetAtEnd resetAtEnd;
    const Secret unblockingCode = secretFrom(kUnblockingCodeVariable);
    const Secret newValue = secretFrom(kNewValueVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const CardPlugin& plugin = *card->plugin;
    CardSession& session = *card->session;
    const State before = stateOf(plugin, session);
    print("before", before);

    Findings unmet;
    requireFullTries(unmet, before, kUnblockingPinId);
    const PinStatusEntry* user = entryOf(before.pins, kUserPinId);
    if (user == nullptr) {
        unmet.push_back("the PIN list does not hold the user PIN");
    } else {
        if (!user->unblockable)
            unmet.push_back("the PIN list does not say the user PIN is unblockable");
        if (user->unblockStyle == UnblockStyle::Unknown)
            unmet.push_back("the user PIN's unblockStyle is Unknown");
        if (user->unblockedBy != std::optional{kUnblockingPinId})
            unmet.push_back("the user PIN's unblockedBy is " + text(user->unblockedBy));
        if (user->unblocksLeft)
            requireMoreThan(unmet, kUserPinId, "unblocksLeft", user->unblocksLeft, 1);
        requireFullTries(unmet, before, kUserPinId);
    }
    if (const PinStatusEntry* puk = entryOf(before.pins, kUnblockingPinId))
        requireMoreThan(unmet, kUnblockingPinId, "usesLeft", puk->usesLeft, 1);
    requireFittingLength(unmet, before, kUnblockingPinId, unblockingCode, kUnblockingCodeVariable);
    // A card that only resets the tries takes no new value; any other takes
    // the one given.
    const bool setsValue = user != nullptr && user->unblockStyle != UnblockStyle::ResetOnly;
    if (setsValue)
        requireFittingLength(unmet, before, kUserPinId, newValue, kNewValueVariable);
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);
    // The tries were full before, so they do not move, and a reset over full
    // tries spends no unblock (measured).
    const Moves spends = {Move{.pin = kUnblockingPinId, .uses = -1}};
    if (const auto moved = movedSince(before, plugin, session))
        GTEST_SKIP() << *moved;
    printSpends(before, spends,
                setsValue ? std::string{"the user PIN's value, which becomes that of "} + kNewValueVariable
                          : std::string{});

    resetAtEnd.arm(card->reader);
    const PINResult unblock =
        plugin.unblockPIN(session, kUserPinId, kUnblockingPinId, unblockingCode, setsValue ? newValue : Secret{});
    std::cout << "[consent] unblock of the user PIN: " << text(unblock) << "\n";
    if (refusedTheSecret(unblock)) {
        markPinFailedAndAbort(__LINE__, "the unblocking code was refused: " + text(unblock));
        return;
    }
    expectNothingLeftGranted(card->reader, kUnblockingPinRef, kMf, "the unblock of the user PIN");

    const State after = stateOf(plugin, session);
    print("after", after);
    EXPECT_EQ(unblock.outcome, PINResultOutcome::Ok);
    const PinStatusEntry* now = entryOf(after.pins, kUserPinId);
    ASSERT_NE(now, nullptr);
    EXPECT_EQ(now->state, PinState::Operational);
    EXPECT_TRUE(now->retriesLeft.has_value());
    EXPECT_EQ(now->retriesLeft, now->retriesMax);
    if (unblock.ok()) {
        expectCounters(before, after, spends);
        if (setsValue)
            std::cout << "[consent] the user PIN now holds the value of " << kNewValueVariable << "\n";
    }
}

// The holder's one step in two calls: the signature PIN leaves transport mode
// under the new value, then the signature key is activated under it. Then the
// key signs, and the signature is checked with the public key the card's key
// directory gives for it. None of it can be undone.
//
// A card on which the first call was already carried out -- the PIN in use,
// the key still waiting -- gets the second call and the signature only.
TEST_F(CardStateConsentHw, ActivateSignaturePinAndKey)
{
    consentGate(kStepActivateSignaturePinAndKey, kNeedsNewValue);
    if (IsSkipped())
        return;
    // Before the session, so that it goes after it.
    CardResetAtEnd resetAtEnd;
    const Secret newValue = secretFrom(kNewValueVariable);

    std::string why;
    auto card = openTheCard(why);
    if (!card)
        GTEST_SKIP() << why;
    const State before = stateOf(*card->plugin, *card->session);
    print("before", before);

    // Which half of the step the card is at. Anything but a PIN in use
    // takes the whole step, whose own checks then decide.
    const PinStatusEntry* signatureBefore = entryOf(before.pins, kSignaturePinId);
    const bool keyOnly = signatureBefore != nullptr && signatureBefore->state == PinState::Operational;
    std::cout << "[consent] branch: "
              << (keyOnly ? "the signature PIN is already in use: key activation and signature only"
                          : "whole step: out of transport mode, key activation, signature")
              << "\n";
    if (!keyOnly) {
        REQUIRE_ENV("LIBRESCRS_TEST_TRANSPORT_PIN");
    }
    const Secret transportValue = keyOnly ? Secret{} : secretFrom(kTransportValueVariable);

    Findings unmet;
    requireFullTries(unmet, before, kSignaturePinId);
    if (signatureBefore != nullptr) {
        if (!keyOnly && signatureBefore->state != PinState::Transport) {
            unmet.push_back("the signature PIN is " + std::string{text(signatureBefore->state)} +
                            ", neither Transport nor Operational");
        }
        requireCounter(unmet, kSignaturePinId, "retriesLeft", signatureBefore->retriesLeft, 3);
        requireCounter(unmet, kSignaturePinId, "retriesMax", signatureBefore->retriesMax, 3);
        if (!keyOnly && !signatureBefore->activatable)
            unmet.push_back("the signature PIN is not activatable");
        // In use and still offered for leaving transport mode: the listing
        // contradicts itself, and nothing is presented on it.
        if (keyOnly && signatureBefore->activatable)
            unmet.push_back("the signature PIN is Operational and activatable at once");
    }
    const auto pending = pendingSignatureKeys(before);
    std::optional<HashChoice> hash;
    if (pending.size() != 1) {
        unmet.push_back("expected exactly one key under the signature PIN that waits for an activation the plugin "
                        "can run, read " +
                        std::to_string(pending.size()));
    } else {
        const KeyData& key = *pending.front();
        if (!key.canSign)
            unmet.push_back("the signature key does not sign");
        if (key.keyInfo.algorithm != PublicKeyAlgorithm::ECDSA)
            unmet.push_back("the signature key is not an elliptic-curve key");
        else if (hash = hashFor(key.keyInfo.bitLength); !hash)
            unmet.push_back("no mechanism for a key of " + std::to_string(key.keyInfo.bitLength) + " bits");
        if (key.publicKey.empty())
            unmet.push_back("the key directory gives no public key for the signature key");
    }
    requireFittingLength(unmet, before, kSignaturePinId, newValue, kNewValueVariable);
    if (!keyOnly && transportValue == newValue) {
        unmet.push_back(std::string{"the values of "} + kTransportValueVariable + " and " + kNewValueVariable +
                        " are equal");
    }
    if (!unmet.empty())
        GTEST_SKIP() << "the card is not in the state this step is written for: " << joined(unmet) << text(before);
    // Copies: the listings they point into are replaced below.
    const KeyData key = *pending.front();
    const HashChoice chosen = *hash;

    // The key's object itself, before: it waits to be activated. Read with
    // the session closed, so that the two do not share the card's selection.
    const std::string reader = card->reader;
    card.reset();
    const auto lifeCycleBefore = signatureKeyLifeCycle(reader, why);
    if (!lifeCycleBefore)
        GTEST_SKIP() << why;
    if (*lifeCycleBefore != kLifeCycleDeactivated) {
        GTEST_SKIP() << "the signature key's object shows life cycle "
                     << hex(std::array<std::uint8_t, 1>{*lifeCycleBefore}) << ", not "
                     << hex(std::array<std::uint8_t, 1>{kLifeCycleDeactivated});
    }

    card = openCard(reader, why);
    if (!card)
        GTEST_SKIP() << why;
    CardPlugin& plugin = *card->plugin;
    CardSession& session = *card->session;
    // The session that presents reads the state once more.
    if (const auto moved = movedSince(before, plugin, session))
        GTEST_SKIP() << *moved;
    printSpends(before, {},
                keyOnly ? "the deactivated state of the signature key"
                        : "the transport mode of the signature PIN, whose value becomes that of "
                          "LIBRESCRS_TEST_NEW_PIN, and the deactivated state of the signature key");

    resetAtEnd.arm(reader);
    if (!keyOnly) {
        // First call: out of transport mode.
        const PINResult change = plugin.activateTransportPin(session, kSignaturePinId, transportValue, newValue);
        std::cout << "[consent] signature PIN out of transport mode: " << text(change) << "\n";
        if (refusedTheSecret(change)) {
            markPinFailedAndAbort(__LINE__, "the transport value was refused: " + text(change));
            return;
        }
        if (!change.ok()) {
            print("after the change that was not carried out", stateOf(plugin, session));
            // Latches the run: which value the PIN holds is not known.
            markPinFailedAndAbort(__LINE__, "the signature PIN did not leave transport mode (" + text(change) +
                                                "): it may hold either value; read the state before presenting either");
            return;
        }

        // Between the calls: the PIN is in use under the new value with its
        // tries full, the key still waits and can still be activated.
        // Anything else and the new value is not presented: the run stops
        // here, with the PIN changed and the key not activated, and the
        // step run again takes the card up from there.
        const State between = stateOf(plugin, session);
        print("between the two calls", between);
        const PinStatusEntry* signature = entryOf(between.pins, kSignaturePinId);
        ASSERT_NE(signature, nullptr) << "the signature PIN left transport mode and is not listed";
        ASSERT_EQ(signature->state, PinState::Operational) << "the signature PIN left transport mode";
        ASSERT_EQ(signature->retriesLeft, 3) << "the signature PIN left transport mode";
        ASSERT_FALSE(signature->activatable) << "the signature PIN left transport mode";
        const KeyData* waiting = LibreSCRS::TestSupport::keyOf(between.keys, key.id);
        ASSERT_NE(waiting, nullptr) << "the signature key vanished from the key list";
        ASSERT_TRUE(waiting->activationPending) << "the signature key no longer waits for its activation";
        ASSERT_TRUE(waiting->activatable) << "the plugin no longer offers the key's activation";
    }

    // Second call: the key. The plugin reads the key's object in the
    // signature DF, presents the new value there, sends the object's
    // activation with nothing selected in between, reads the object again
    // and answers Ok only when that reading shows it active.
    const PINResult activation = plugin.activateSigningKey(session, key.id, newValue);
    std::cout << "[consent] signature key activation: " << text(activation) << "\n";
    if (refusedTheSecret(activation)) {
        markPinFailedAndAbort(__LINE__, std::string{"the value of "} + kNewValueVariable +
                                            " was refused for the signature PIN: " + text(activation));
        return;
    }
    ASSERT_EQ(activation.outcome, PINResultOutcome::Ok)
        << "the signature PIN is in use and the key is not activated; the step run again takes it up from there";

    const State after = stateOf(plugin, session);
    print("after", after);
    {
        const PinStatusEntry* signature = entryOf(after.pins, kSignaturePinId);
        ASSERT_NE(signature, nullptr);
        EXPECT_EQ(signature->state, PinState::Operational);
        EXPECT_EQ(signature->retriesLeft, 3);
        EXPECT_FALSE(signature->activatable);
        const KeyData* active = LibreSCRS::TestSupport::keyOf(after.keys, key.id);
        ASSERT_NE(active, nullptr) << "the signature key vanished from the key list";
        EXPECT_FALSE(active->activationPending);
        EXPECT_FALSE(active->activatable);
        EXPECT_EQ(active->publicKey, key.publicKey);
    }

    // The key signs under the new value, and what it signed verifies with
    // the public key of the key directory -- checked here, apart from the
    // check the plugin makes itself.
    const std::vector<std::uint8_t> digest = digestOf(chosen.digest(), "a message signed by an activated key");
    ASSERT_FALSE(digest.empty());
    ASSERT_TRUE(depositPinIfTriesKnown(plugin, session, after.pins, kSignaturePinId, newValue.view(), nullptr))
        << "the signature PIN's tries are not known to be full: nothing was deposited and nothing signed";
    const auto signedDigest = plugin.sign(session, key.id, digest, chosen.mechanism);
    EXPECT_TRUE(plugin.depositPin(session, kSignaturePinId, Secret{})) << "the deposit was not erased";
    if (signedDigest.outcome == SignResultOutcome::PinIncorrect ||
        signedDigest.outcome == SignResultOutcome::PinBlocked) {
        markPinFailedAndAbort(__LINE__, "the signature PIN was refused for the signature");
        return;
    }
    ASSERT_TRUE(signedDigest.ok()) << "sign outcome " << static_cast<int>(signedDigest.outcome);
    EXPECT_TRUE(LibreSCRS::Tests::ecdsaVerifyRawWithSpki(key.publicKey, signedDigest.signature, digest));

    const State afterSigning = stateOf(plugin, session);
    if (const PinStatusEntry* signature = entryOf(afterSigning.pins, kSignaturePinId)) {
        EXPECT_EQ(signature->retriesLeft, 3);
    } else {
        ADD_FAILURE() << "the signature PIN vanished from the PIN list";
    }
    // Nothing but the PIN's mode and the key's state moved: no counter of
    // any PIN.
    expectCounters(before, afterSigning);

    // The key's object itself, after: active.
    card.reset();
    const auto lifeCycleAfter = signatureKeyLifeCycle(reader, why);
    ASSERT_TRUE(lifeCycleAfter.has_value()) << why;
    EXPECT_EQ(*lifeCycleAfter, kLifeCycleActive);
}
